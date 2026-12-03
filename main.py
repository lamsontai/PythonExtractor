import os
import sys
import struct
import zlib
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

MAGIC = b'MEI\014\013\012\013\016'  # Chữ ký chuẩn của PyInstaller


class PyInstallerExtractor:
    def __init__(self, exe_path, output_dir, log_callback):
        self.exe_path = exe_path
        self.output_dir = output_dir
        self.log = log_callback

    def extract(self):
        with open(self.exe_path, 'rb') as f:
            data = f.read()

        # Tìm vị trí cookie của PyInstaller từ cuối file
        cookie_pos = data.rfind(MAGIC)
        if cookie_pos == -1:
            raise ValueError("Không tìm thấy chữ ký PyInstaller. File này không phải EXE đóng gói bằng PyInstaller.")

        # Đọc thông tin Cookie (PyInstaller 2.1+, 88 bytes)
        cookie_size = 88
        magic, pkg_len, toc_offset, toc_len, pyver, pylibname = struct.unpack(
            '!8siiii64s', data[cookie_pos:cookie_pos + cookie_size]
        )

        py_major = pyver // 100 if pyver >= 100 else pyver // 10
        py_minor = pyver % 100 if pyver >= 100 else pyver % 10
        self.log(f"[+] Phát hiện phiên bản Python đóng gói: {py_major}.{py_minor}")

        overlay_pos = cookie_pos + cookie_size - pkg_len
        toc_pos = overlay_pos + toc_offset
        toc_end = toc_pos + toc_len

        os.makedirs(self.output_dir, exist_ok=True)
        extracted_pyc_files = []

        # Duyệt Table of Contents (TOC) để giải nén từng file
        pos = toc_pos
        while pos < toc_end:
            entry_size, entry_pos, cmprsd_size, uncmprsd_size, cmprs_flag, type_flag = struct.unpack(
                '!iIIIBB', data[pos:pos + 18]
            )
            name_len = entry_size - 18
            raw_name = data[pos + 18:pos + 18 + name_len]
            name = raw_name.split(b'\x00')[0].decode('utf-8', errors='replace')
            pos += entry_size

            # Bỏ qua các mục hệ thống không cần thiết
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
            out_name = name

            # Nếu là script chính (type 's'), thêm đuôi .pyc
            if type_char == 's' and not out_name.endswith('.pyc'):
                out_name += '.pyc'

            out_path = os.path.join(self.output_dir, out_name)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)

            with open(out_path, 'wb') as out_f:
                # Script chính bị PyInstaller lược bỏ 16-byte header .pyc
                if type_char == 's':
                    # Ghi header giả lập chuẩn Python 3.7+ (16 bytes) để công cụ decompile đọc được
                    out_f.write(b'\x00' * 16)
                out_f.write(file_data)

            self.log(f"[+] Đã trích xuất: {out_name}")
            if out_name.endswith('.pyc'):
                extracted_pyc_files.append(out_path)

        self.log(f"\n[OK] Hoàn tất! Tổng số file .pyc tìm thấy: {len(extracted_pyc_files)}")
        self.try_decompile(extracted_pyc_files)

    def try_decompile(self, pyc_files):
        # Kiểm tra xem có file pycdc.exe nằm cùng thư mục chạy hay không
        base_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.dirname(__file__)
        pycdc_path = os.path.join(base_dir, "pycdc.exe")

        if not os.path.exists(pycdc_path):
            self.log("[i] Không thấy 'pycdc.exe' cùng thư mục. Các file đã được lưu ở dạng .pyc.")
            self.log("[i] Mẹo: Tải pycdc.exe đặt cạnh file này để tự động dịch .pyc sang .py.")
            return

        self.log("\n[*] Phát hiện pycdc.exe -> Đang tự động dịch ngược sang .py...")
        for pyc in pyc_files:
            py_out = pyc[:-1]  # Đổi .pyc thành .py
            try:
                result = subprocess.run(
                    [pycdc_path, pyc],
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    errors='replace'
                )
                if result.stdout.strip():
                    with open(py_out, 'w', encoding='utf-8') as f:
                        f.write(result.stdout)
                    self.log(f"[PY] Đã dịch thành công: {os.path.basename(py_out)}")
            except Exception as e:
                self.log(f"[!] Lỗi khi dịch {os.path.basename(pyc)}: {e}")


class AppGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PyInstaller EXE Extractor")
        self.root.geometry("680x460")
        self.root.resizable(False, False)

        # Chọn file EXE
        tk.Label(root, text="File EXE nguồn (PyInstaller):", font=("Segoe UI", 10, "bold")).place(x=20, y=15)
        self.exe_var = tk.StringVar()
        tk.Entry(root, textvariable=self.exe_var, width=68).place(x=20, y=42)
        tk.Button(root, text="Chọn File...", command=self.browse_exe, width=12).place(x=560, y=39)

        # Chọn thư mục xuất
        tk.Label(root, text="Thư mục lưu kết quả:", font=("Segoe UI", 10, "bold")).place(x=20, y=80)
        self.out_var = tk.StringVar()
        tk.Entry(root, textvariable=self.out_var, width=68).place(x=20, y=107)
        tk.Button(root, text="Chọn Thư mục...", command=self.browse_out, width=12).place(x=560, y=104)

        # Nút chạy
        self.btn_run = tk.Button(
            root, text="BẮT ĐẦU CHIẾT XUẤT", command=self.start_extract,
            bg="#0078D7", fg="white", font=("Segoe UI", 10, "bold"), height=2, width=25
        )
        self.btn_run.place(x=235, y=150)

        # Khung log
        tk.Label(root, text="Nhật ký xử lý:", font=("Segoe UI", 9)).place(x=20, y=205)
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
                self.root.after(0, lambda: messagebox.showinfo("Thành công", f"Đã chiết xuất xong vào:\n{out_dir}"))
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