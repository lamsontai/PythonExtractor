import os
import sys
import struct
import zlib
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

MAGIC = b'MEI\014\013\012\013\016'  # Chữ ký chuẩn của PyInstaller

# Bảng mã Magic chuẩn theo (major, minor) của Python
PYC_MAGIC_MAP = {
    (3, 7): struct.pack('<H2s', 3394, b'\r\n'),
    (3, 8): struct.pack('<H2s', 3413, b'\r\n'),
    (3, 9): struct.pack('<H2s', 3425, b'\r\n'),
    (3, 10): struct.pack('<H2s', 3439, b'\r\n'),
    (3, 11): struct.pack('<H2s', 3495, b'\r\n'),
    (3, 12): struct.pack('<H2s', 3531, b'\r\n'),
    (3, 13): struct.pack('<H2s', 3571, b'\r\n'),
    (3, 14): struct.pack('<H2s', 3627, b'\r\n'),
}


def has_valid_pyc_header(data: bytes) -> bool:
    """Kiểm tra xem dữ liệu đã có sẵn 16-byte header chuẩn của file .pyc chưa."""
    return len(data) >= 16 and data[2:4] == b'\r\n'


def get_pycdc_path():
    """Tìm đường dẫn pycdc.exe từ gói nhúng PyInstaller (_MEIPASS) hoặc thư mục hiện tại."""
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        bundled = os.path.join(sys._MEIPASS, "pycdc.exe")
        if os.path.exists(bundled):
            return bundled

    base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
    local = os.path.join(base_dir, "pycdc.exe")
    return local if os.path.exists(local) else None


class PyInstallerExtractor:
    def __init__(self, exe_path, output_dir, log_callback):
        self.exe_path = exe_path
        self.output_dir = output_dir
        self.log = log_callback

    def extract(self):
        with open(self.exe_path, 'rb') as f:
            data = f.read()

        cookie_pos = data.rfind(MAGIC)
        if cookie_pos == -1:
            raise ValueError("Không tìm thấy chữ ký PyInstaller. File này không phải EXE đóng gói bằng PyInstaller.")

        cookie_size = 88
        magic, pkg_len, toc_offset, toc_len, pyver, pylibname = struct.unpack(
            '!8siiii64s', data[cookie_pos:cookie_pos + cookie_size]
        )

        py_major = pyver // 100 if pyver >= 100 else pyver // 10
        py_minor = pyver % 100 if pyver >= 100 else pyver % 10
        self.log(f"[+] Phiên bản Python đóng gói: {py_major}.{py_minor}")

        overlay_pos = cookie_pos + cookie_size - pkg_len
        toc_pos = overlay_pos + toc_offset
        toc_end = toc_pos + toc_len

        os.makedirs(self.output_dir, exist_ok=True)
        entries = []
        detected_header = None

        # Đọc toàn bộ mục lục (TOC)
        pos = toc_pos
        while pos < toc_end:
            entry_size, entry_pos, cmprsd_size, uncmprsd_size, cmprs_flag, type_flag = struct.unpack(
                '!iIIIBB', data[pos:pos + 18]
            )
            name_len = entry_size - 18
            raw_name = data[pos + 18:pos + 18 + name_len]
            name = raw_name.split(b'\x00')[0].decode('utf-8', errors='replace')
            pos += entry_size

            if not name or name.startswith('..'):
                continue

            file_data = data[overlay_pos + entry_pos:overlay_pos + entry_pos + cmprsd_size]
            if cmprs_flag == 1:
                try:
                    file_data = zlib.decompress(file_data)
                except Exception as e:
                    self.log(f"[!] Lỗi giải nén {name}: {e}")
                    continue

            type_char = chr(type_flag)
            # Chỉ lấy header mẫu nếu entry thực sự có chữ ký \r\n hợp lệ ở byte 2..4
            if type_char in ('m', 'M') and detected_header is None and has_valid_pyc_header(file_data):
                detected_header = file_data[:16]

            entries.append((name, type_char, file_data))

        # Tạo header chuẩn từ phiên bản Python nếu không tìm thấy header có sẵn
        if detected_header is not None:
            pyc_header = detected_header
        else:
            magic_bytes = PYC_MAGIC_MAP.get((py_major, py_minor), struct.pack('<H2s', 3495, b'\r\n'))
            pyc_header = magic_bytes + (b'\x00' * 12)

        extracted_pyc_files = []
        for name, type_char, file_data in entries:
            out_name = name
            is_python_code = type_char in ('s', 'm', 'M')

            if is_python_code and not out_name.endswith('.pyc'):
                out_name += '.pyc'

            out_path = os.path.join(self.output_dir, out_name)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)

            with open(out_path, 'wb') as out_f:
                if is_python_code and not has_valid_pyc_header(file_data):
                    out_f.write(pyc_header)
                out_f.write(file_data)

            self.log(f"[+] Đã trích xuất: {out_name}")
            if out_name.endswith('.pyc'):
                extracted_pyc_files.append(out_path)

        self.log(f"\n[OK] Hoàn tất giải nén! Tìm thấy {len(extracted_pyc_files)} file .pyc.")
        self.try_decompile(extracted_pyc_files)

    def try_decompile(self, pyc_files):
        pycdc_path = get_pycdc_path()
        if not pycdc_path:
            self.log("[!] Không tìm thấy pycdc.exe tích hợp. Dừng ở bước xuất file .pyc.")
            return

        self.log("\n[*] Đang tự động dịch ngược .pyc sang .py bằng pycdc tích hợp...")
        creation_flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        success_count = 0

        for pyc in pyc_files:
            base_name = os.path.basename(pyc)
            # Bỏ qua các file khởi động nội bộ của PyInstaller
            if base_name.startswith(('pyiboot', 'pyi_rth_', 'pyimod')):
                continue

            py_out = pyc[:-1]  # .pyc -> .py
            try:
                result = subprocess.run(
                    [pycdc_path, pyc],
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    errors='replace',
                    creationflags=creation_flags
                )
                if result.stdout.strip():
                    with open(py_out, 'w', encoding='utf-8') as f:
                        f.write(result.stdout)
                    self.log(f"[PY] Đã dịch thành công: {os.path.basename(py_out)}")
                    success_count += 1
                elif result.stderr.strip():
                    err_line = result.stderr.strip().splitlines()[0]
                    self.log(f"[!] Cảnh báo khi dịch {base_name}: {err_line}")
            except Exception as e:
                self.log(f"[!] Lỗi khi dịch {base_name}: {e}")

        self.log(f"\n[HOÀN TẤT] Đã dịch sang mã nguồn .py: {success_count} file.")


class AppGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PyInstaller EXE Extractor (Tích hợp pycdc)")
        self.root.geometry("680x470")
        self.root.resizable(False, False)

        tk.Label(root, text="File EXE nguồn (PyInstaller):", font=("Segoe UI", 10, "bold")).place(x=20, y=15)
        self.exe_var = tk.StringVar()
        tk.Entry(root, textvariable=self.exe_var, width=68).place(x=20, y=42)
        tk.Button(root, text="Chọn File...", command=self.browse_exe, width=12).place(x=560, y=39)

        tk.Label(root, text="Thư mục lưu kết quả:", font=("Segoe UI", 10, "bold")).place(x=20, y=80)
        self.out_var = tk.StringVar()
        tk.Entry(root, textvariable=self.out_var, width=68).place(x=20, y=107)
        tk.Button(root, text="Chọn Thư mục...", command=self.browse_out, width=12).place(x=560, y=104)

        self.btn_run = tk.Button(
            root, text="BẮT ĐẦU CHIẾT XUẤT & DỊCH CODE", command=self.start_extract,
            bg="#0078D7", fg="white", font=("Segoe UI", 10, "bold"), height=2, width=32
        )
        self.btn_run.place(x=205, y=150)

        status_text = "Sẵn sàng (Đã nhúng pycdc.exe)" if get_pycdc_path() else "Chế độ chỉ trích xuất .pyc (Chưa nhúng pycdc.exe)"
        tk.Label(root, text=f"Trạng thái: {status_text}", fg="#2E7D32", font=("Segoe UI", 9, "bold")).place(x=20, y=205)

        self.log_box = scrolledtext.ScrolledText(root, width=78, height=13, font=("Consolas", 9))
        self.log_box.place(x=20, y=230)

    def browse_exe(self):
        path = filedialog.askopenfilename(filetypes=[("Executable Files", "*.exe")])
        if path:
            self.exe_var.set(path)
            if not self.out_var.get():
                self.out_var.set(path + "_extracted")

    def browse_out(self):
        path = filedialog.askdirectory()
        if path:
            self.out_var.set(path)

    def write_log(self, text):
        self.log_box.insert(tk.END, text + "\n")
        self.log_box.see(tk.END)

    def start_extract(self):
        exe_path = self.exe_var.get().strip()
        out_dir = self.out_var.get().strip()

        if not exe_path or not os.path.exists(exe_path):
            messagebox.showerror("Lỗi", "Vui lòng chọn file .exe hợp lệ!")
            return

        self.btn_run.config(state=tk.DISABLED)
        self.log_box.delete(1.0, tk.END)
        self.write_log(f"[*] Bắt đầu phân tích: {os.path.basename(exe_path)}")

        def worker():
            try:
                extractor = PyInstallerExtractor(exe_path, out_dir, lambda msg: self.root.after(0, self.write_log, msg))
                extractor.extract()
                self.root.after(0, lambda: messagebox.showinfo("Thành công", f"Đã chiết xuất và dịch code vào:\n{out_dir}"))
            except Exception as e:
                self.root.after(0, self.write_log, f"[LỖI] {str(e)}")
                self.root.after(0, lambda: messagebox.showerror("Lỗi", str(e)))
            finally:
                self.root.after(0, lambda: self.btn_run.config(state=tk.NORMAL))

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    root = tk.Tk()
    app = AppGUI(root)
    root.mainloop()
