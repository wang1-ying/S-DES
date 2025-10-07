import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from typing import List, Tuple, Dict
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# -----------------------------
# S-DES 算法实现
# -----------------------------
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8  = [6, 3, 7, 4, 8, 5, 10, 9]
IP  = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP  = [4, 1, 2, 3, 2, 3, 4, 1]
P4  = [2, 4, 3, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]
S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]


def str_to_bits(s: str) -> List[int]:
    return [0 if ch == '0' else 1 for ch in s]


def bits_to_str(bits: List[int]) -> str:
    return ''.join('1' if b else '0' for b in bits)


def permute(bits: List[int], table: List[int]) -> List[int]:
    return [bits[i - 1] for i in table]


def left_shift(bits: List[int], n: int) -> List[int]:
    n %= len(bits)
    return bits[n:] + bits[:n]


def sbox_lookup(bits4: List[int], sbox: List[List[int]]) -> List[int]:
    row = (bits4[0] << 1) | bits4[3]
    col = (bits4[1] << 1) | bits4[2]
    val = sbox[row][col]
    return [(val >> 1) & 1, val & 1]


def generate_keys(key10: List[int]) -> Tuple[List[int], List[int], Dict[str, str]]:
    if len(key10) != 10:
        raise ValueError("Key must be 10 bits.")
    trace = {}
    p10 = permute(key10, P10)
    trace['P10'] = bits_to_str(p10)
    left, right = p10[:5], p10[5:]
    left1 = left_shift(left, 1); right1 = left_shift(right, 1)
    trace['LS-1 left'] = bits_to_str(left1); trace['LS-1 right'] = bits_to_str(right1)
    k1 = permute(left1 + right1, P8); trace['K1'] = bits_to_str(k1)
    left2 = left_shift(left1, 2); right2 = left_shift(right1, 2)
    trace['LS-2 left'] = bits_to_str(left2); trace['LS-2 right'] = bits_to_str(right2)
    k2 = permute(left2 + right2, P8); trace['K2'] = bits_to_str(k2)
    return k1, k2, trace


def fk_with_trace(bits8: List[int], subkey: List[int]) -> Tuple[List[int], Dict[str, str]]:
    trace = {}
    L = bits8[:4]; R = bits8[4:]
    trace['L_in'] = bits_to_str(L); trace['R_in'] = bits_to_str(R)
    ep = permute(R, EP); trace['EP(R)'] = bits_to_str(ep)
    xor_with_key = [a ^ b for a, b in zip(ep, subkey)]; trace['EP xor sub'] = bits_to_str(xor_with_key)
    left4 = xor_with_key[:4]; right4 = xor_with_key[4:]
    trace['left4'] = bits_to_str(left4); trace['right4'] = bits_to_str(right4)
    s0_bits = sbox_lookup(left4, S0); s1_bits = sbox_lookup(right4, S1)
    trace['S0_out'] = bits_to_str(s0_bits); trace['S1_out'] = bits_to_str(s1_bits)
    p4_bits = permute(s0_bits + s1_bits, P4); trace['P4'] = bits_to_str(p4_bits)
    newL = [a ^ b for a,  b in zip(L, p4_bits)]; trace['L_out'] = bits_to_str(newL)
    trace['R_out'] = bits_to_str(R)
    return newL + R, trace


def fk(bits8: List[int], subkey: List[int]) -> List[int]:
    res, _ = fk_with_trace(bits8, subkey)
    return res


def encrypt_block(plain8: List[int], k1: List[int], k2: List[int], verbose=False) -> Tuple[List[int], Dict]:
    trace = {}
    ip = permute(plain8, IP); trace['IP'] = bits_to_str(ip)
    if verbose:
        out1, t1 = fk_with_trace(ip, k1); trace['Round1'] = t1
    else:
        out1 = fk(ip, k1)
    trace['After_fk1'] = bits_to_str(out1)
    swapped = out1[4:] + out1[:4]; trace['Swap'] = bits_to_str(swapped)
    if verbose:
        out2, t2 = fk_with_trace(swapped, k2); trace['Round2'] = t2
    else:
        out2 = fk(swapped, k2)
    trace['After_fk2'] = bits_to_str(out2)
    cipher = permute(out2, IP_INV); trace['IP^-1'] = bits_to_str(cipher)
    return cipher, trace


def decrypt_block(cipher8: List[int], k1: List[int], k2: List[int], verbose=False) -> Tuple[List[int], Dict]:
    trace = {}
    ip = permute(cipher8, IP); trace['IP'] = bits_to_str(ip)
    if verbose:
        out1, t1 = fk_with_trace(ip, k2); trace['Round1'] = t1
    else:
        out1 = fk(ip, k2)
    trace['After_fk1'] = bits_to_str(out1)
    swapped = out1[4:] + out1[:4]; trace['Swap'] = bits_to_str(swapped)
    if verbose:
        out2, t2 = fk_with_trace(swapped, k1); trace['Round2'] = t2
    else:
        out2 = fk(swapped, k1)
    trace['After_fk2'] = bits_to_str(out2)
    plain = permute(out2, IP_INV); trace['IP^-1'] = bits_to_str(plain)
    return plain, trace


# -----------------------------
# UI: 配色与样式设定
# -----------------------------
PRIMARY = "#2B556B"        # 深蓝灰
ACCENT = "#5EA4C5"         # 亮蓝
BG = "#F4F7F8"             # 整体背景（温和米白/灰）
CARD = "#FFFFFF"           # 卡片白（内框）
TEXT = "#1F2D30"           # 主文本色
MUTED = "#6D7B7E"          # 次文本色
SUCCESS = "#2E8B57"

# -----------------------------
# GUI 类
# -----------------------------
class SDesApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("S-DES 可视化（升级界面）")
        root.geometry("920x640")
        root.configure(bg=BG)
        self._setup_style()
        self._build_header()
        self._build_notebook()

        # 暴力破解控制状态
        self.brute_thread = None
        self.brute_stop_flag = threading.Event()
        self.brute_progress = 0
        self.brute_found_keys = []

    def _setup_style(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')  # 选择一个比较干净的主题
        style.configure('TNotebook', background=BG)
        style.configure('TFrame', background=BG)
        style.configure('Card.TFrame', background=CARD, relief='flat')
        style.configure('Header.TLabel', background=BG, foreground=PRIMARY, font=('Helvetica', 14, 'bold'))
        style.configure('Small.TLabel', background=BG, foreground=MUTED, font=('Helvetica', 10))
        style.configure('Accent.TButton', background=ACCENT, foreground='white', font=('Helvetica', 10, 'bold'))
        style.map('Accent.TButton',
                  background=[('active', '#4a92b0')])
        style.configure('Primary.TButton', background=PRIMARY, foreground='white')
        # Progressbar style
        style.configure("blue.Horizontal.TProgressbar", troughcolor=CARD, background=ACCENT)

    def _build_header(self):
        header = ttk.Frame(self.root, style='TFrame', padding=(14, 10))
        header.pack(fill='x')

        title = ttk.Label(header, text="S-DES 演示与测试平台", style='Header.TLabel')
        title.pack(side='left')
        subtitle = ttk.Label(header, text="基本加解密 • 暴力破解 • 可视化步骤", style='Small.TLabel')
        subtitle.pack(side='left', padx=(10,0))

        credit = ttk.Label(header, text="（PyCharm演示版）", style='Small.TLabel')
        credit.pack(side='right')

    def _build_notebook(self):
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=18, pady=(0,18))

        # Tab 1: Basic
        tab_basic = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_basic, text="基本加解密")

        # Tab 2: Brute Force
        tab_brute = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_brute, text="暴力破解")

        self._build_basic_tab(tab_basic)
        self._build_brute_tab(tab_brute)

    # -----------------------------
    # Basic tab
    # -----------------------------
    def _build_basic_tab(self, parent):
        root = parent
        # 左右两栏布局：左为输入与操作，右为输出/步骤卡片
        left = ttk.Frame(root, style='Card.TFrame', padding=12)
        right = ttk.Frame(root, style='Card.TFrame', padding=12)
        left.place(relx=0.02, rely=0.02, relwidth=0.48, relheight=0.94)
        right.place(relx=0.52, rely=0.02, relwidth=0.46, relheight=0.94)

        # Left content
        ttk.Label(left, text="10-bit 密钥", style='Small.TLabel').pack(anchor='w')
        self.key_var = tk.StringVar(value="1010000010")
        key_entry = ttk.Entry(left, textvariable=self.key_var, font=('Consolas', 12))
        key_entry.pack(fill='x', pady=6)

        ttk.Label(left, text="模式", style='Small.TLabel').pack(anchor='w', pady=(6,0))
        self.mode_var = tk.StringVar(value='bits')
        mode_frame = ttk.Frame(left, style='TFrame')
        mode_frame.pack(anchor='w', pady=6)
        ttk.Radiobutton(mode_frame, text="8-bit（二进制）", variable=self.mode_var, value='bits').pack(side='left', padx=(0,10))
        ttk.Radiobutton(mode_frame, text="ASCII 字符串", variable=self.mode_var, value='ascii').pack(side='left')

        ttk.Label(left, text="输入（明文或密文）", style='Small.TLabel').pack(anchor='w', pady=(8,0))
        self.input_area = scrolledtext.ScrolledText(left, height=6)
        self.input_area.pack(fill='both', expand=True, pady=6)
        self.input_area.insert('1.0', '11010111')

        # options
        self.show_steps_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(left, text="显示中间步骤（P10/LS/IP/...）", variable=self.show_steps_var).pack(anchor='w', pady=(6,0))

        btn_frame = ttk.Frame(left)
        btn_frame.pack(pady=10)
        ttk.Button(btn_frame, text="Encrypt 加密", style='Accent.TButton', command=self.basic_encrypt).grid(row=0, column=0, padx=6)
        ttk.Button(btn_frame, text="Decrypt 解密", style='Accent.TButton', command=self.basic_decrypt).grid(row=0, column=1, padx=6)
        ttk.Button(btn_frame, text="示例 Demo", command=self.basic_demo).grid(row=0, column=2, padx=6)

        # Right content: 输出展示卡片
        ttk.Label(right, text="结果与步骤", style='Small.TLabel').pack(anchor='w')
        self.output_area = scrolledtext.ScrolledText(right, height=22)
        self.output_area.pack(fill='both', expand=True, pady=6)
        self.status_label = ttk.Label(right, text="准备就绪 😊", style='Small.TLabel')
        self.status_label.pack(anchor='w')

    def _display_output(self, text: str):
        self.output_area.insert(tk.END, text + "\n")
        self.output_area.see(tk.END)

    def _clear_output(self):
        self.output_area.delete('1.0', tk.END)

    def basic_demo(self):
        self.key_var.set("1010000010")
        if self.mode_var.get() == 'bits':
            self.input_area.delete('1.0', tk.END)
            self.input_area.insert('1.0', '11010111')
        else:
            self.input_area.delete('1.0', tk.END)
            self.input_area.insert('1.0', 'HELLO')
        self._display_output("示例已加载。点击 Encrypt 或 Decrypt 试试吧～")
        self.status_label.config(text="示例已准备")

    def validate_key(self, k: str) -> bool:
        if len(k) != 10 or any(ch not in '01' for ch in k):
            messagebox.showerror("密钥格式错误", "密钥必须是 10 位二进制字符串（0/1）")
            return False
        return True

    def basic_encrypt(self):
        key = self.key_var.get().strip()
        if not self.validate_key(key):
            return
        data = self.input_area.get('1.0', tk.END).strip()
        if not data:
            messagebox.showerror("输入为空", "请输入要加密的明文")
            return
        try:
            k1, k2, trace_k = generate_keys(str_to_bits(key))
        except Exception as e:
            messagebox.showerror("密钥生成错误", str(e))
            return

        self._clear_output()
        self._display_output(f"K1 = {bits_to_str(k1)}    K2 = {bits_to_str(k2)}")
        if self.show_steps_var.get():
            self._display_output("---- 子密钥生成 ----")
            for k, v in trace_k.items():
                self._display_output(f"{k}: {v}")
            self._display_output("--------------------")

        if self.mode_var.get() == 'bits':
            s = data.splitlines()[0].strip()
            if len(s) != 8 or any(c not in '01' for c in s):
                messagebox.showerror("输入错误", "二进制模式下请输入 8 位字符串，例如 11010111")
                return
            out_bits, trace = encrypt_block(str_to_bits(s), k1, k2, verbose=self.show_steps_var.get())
            self._display_output(f"明文 (8-bit): {s}")
            self._display_output(f"密文 (8-bit): {bits_to_str(out_bits)}")
            self._display_output(f"密文 (hex): {hex(int(bits_to_str(out_bits),2))}")
            if self.show_steps_var.get():
                self._display_output("---- 轮函数 ----")
                for k,v in trace.items():
                    self._display_output(f"{k}: {v}")
                self._display_output("----------------")
            self.status_label.config(text="加密完成 ✅")
        else:
            out_bytes = []
            for ch in data:
                b = ord(ch)
                bits = [(b >> i) & 1 for i in reversed(range(8))]
                out_bits, _ = encrypt_block(bits, k1, k2, verbose=False)
                vb = int(bits_to_str(out_bits), 2)
                out_bytes.append(vb)
            hexstr = ' '.join(format(x, '02x') for x in out_bytes)
            self._display_output(f"明文（ASCII）: {repr(data)}")
            self._display_output(f"密文 (hex bytes): {hexstr}")
            self.status_label.config(text="ASCII 加密完成 ✅")

    def basic_decrypt(self):
        key = self.key_var.get().strip()
        if not self.validate_key(key):
            return
        data = self.input_area.get('1.0', tk.END).strip()
        if not data:
            messagebox.showerror("输入为空", "请输入要解密的密文")
            return
        try:
            k1, k2, trace_k = generate_keys(str_to_bits(key))
        except Exception as e:
            messagebox.showerror("密钥生成错误", str(e))
            return

        self._clear_output()
        self._display_output(f"K1 = {bits_to_str(k1)}    K2 = {bits_to_str(k2)}")
        if self.show_steps_var.get():
            self._display_output("---- 子密钥生成 ----")
            for k, v in trace_k.items():
                self._display_output(f"{k}: {v}")
            self._display_output("--------------------")

        if self.mode_var.get() == 'bits':
            s = data.splitlines()[0].strip()
            if len(s) != 8 or any(c not in '01' for c in s):
                messagebox.showerror("输入错误", "二进制模式下请输入 8 位字符串，例如 01110000")
                return
            out_bits, trace = decrypt_block(str_to_bits(s), k1, k2, verbose=self.show_steps_var.get())
            self._display_output(f"密文 (8-bit): {s}")
            self._display_output(f"明文 (8-bit): {bits_to_str(out_bits)}")
            try:
                self._display_output(f"明文 (char): {chr(int(bits_to_str(out_bits),2))}")
            except Exception:
                pass
            if self.show_steps_var.get():
                self._display_output("---- 轮函数 ----")
                for k,v in trace.items():
                    self._display_output(f"{k}: {v}")
                self._display_output("----------------")
            self.status_label.config(text="解密完成 ✅")
        else:
            s = data.strip()
            tokens = s.replace(',', ' ').split()
            is_hex_mode = all(all(c in "0123456789abcdefABCDEF" for c in tok) and 1 <= len(tok) <= 2 for tok in tokens)
            if is_hex_mode:
                bytes_list = [int(tok, 16) for tok in tokens]
            else:
                bytes_list = [ord(ch) for ch in s]
            out_chars = []
            for vb in bytes_list:
                bits = [(vb >> i) & 1 for i in reversed(range(8))]
                plain_bits, _ = decrypt_block(bits, k1, k2, verbose=False)
                out_chars.append(chr(int(bits_to_str(plain_bits),2)))
            out_str = ''.join(out_chars)
            self._display_output("解密后（尝试文本显示）：")
            self._display_output(repr(out_str))
            self._display_output("逐字节(8-bit)： " + ' '.join(format(ord(c), '08b') for c in out_str))
            self.status_label.config(text="ASCII 解密完成 ✅")

    # -----------------------------
    # Brute Force tab
    # -----------------------------
    def _build_brute_tab(self, parent):
        root = parent
        left = ttk.Frame(root, style='Card.TFrame', padding=12)
        right = ttk.Frame(root, style='Card.TFrame', padding=12)
        left.place(relx=0.02, rely=0.02, relwidth=0.48, relheight=0.94)
        right.place(relx=0.52, rely=0.02, relwidth=0.46, relheight=0.94)

        ttk.Label(left, text="已知明文 P（8-bit）", style='Small.TLabel').pack(anchor='w')
        self.bp_plain = ttk.Entry(left, font=('Consolas', 12))
        self.bp_plain.pack(fill='x', pady=6)
        self.bp_plain.insert(0, '11010111')

        ttk.Label(left, text="已知密文 C（8-bit）", style='Small.TLabel').pack(anchor='w')
        self.bp_cipher = ttk.Entry(left, font=('Consolas', 12))
        self.bp_cipher.pack(fill='x', pady=6)
        self.bp_cipher.insert(0, '01110000')

        ttk.Label(left, text="并行线程数（workers）", style='Small.TLabel').pack(anchor='w', pady=(8,0))
        self.workers_var = tk.IntVar(value=8)
        workers_spin = ttk.Spinbox(left, from_=1, to=64, textvariable=self.workers_var, width=6)
        workers_spin.pack(anchor='w', pady=6)

        ttk.Label(left, text="暴力破解操作", style='Small.TLabel').pack(anchor='w', pady=(8,0))
        btn_frame = ttk.Frame(left)
        btn_frame.pack(pady=6)
        self.start_btn = ttk.Button(btn_frame, text="Start 破解", style='Accent.TButton', command=self.start_bruteforce)
        self.start_btn.grid(row=0, column=0, padx=6)
        self.stop_btn = ttk.Button(btn_frame, text="Stop 停止", command=self.stop_bruteforce)
        self.stop_btn.grid(row=0, column=1, padx=6)

        ttk.Label(left, text="进度 / 用时", style='Small.TLabel').pack(anchor='w', pady=(10,0))
        self.progress = ttk.Progressbar(left, style="blue.Horizontal.TProgressbar", maximum=1024, length=300)
        self.progress.pack(pady=6)
        self.time_label = ttk.Label(left, text="用时: 0.000 秒", style='Small.TLabel')
        self.time_label.pack(anchor='w')

        ttk.Label(right, text="结果输出（找到的密钥）", style='Small.TLabel').pack(anchor='w')
        self.brute_output = scrolledtext.ScrolledText(right, height=18)
        self.brute_output.pack(fill='both', expand=True, pady=6)
        self.brute_status = ttk.Label(right, text="等待操作", style='Small.TLabel')
        self.brute_status.pack(anchor='w')

    def start_bruteforce(self):
        p = self.bp_plain.get().strip()
        c = self.bp_cipher.get().strip()
        if len(p) != 8 or any(ch not in '01' for ch in p):
            messagebox.showerror("输入错误", "明文 P 必须是 8 位二进制串")
            return
        if len(c) != 8 or any(ch not in '01' for ch in c):
            messagebox.showerror("输入错误", "密文 C 必须是 8 位二进制串")
            return
        workers = max(1, int(self.workers_var.get()))
        self.brute_found_keys = []
        self.brute_progress = 0
        self.brute_stop_flag.clear()
        self.progress['value'] = 0
        self.brute_output.delete('1.0', tk.END)
        self.brute_start_time = time.perf_counter()
        self.brute_status.config(text="正在破解...（请勿关闭窗口）")
        self.start_btn.state(['disabled'])
        # 后台线程执行暴力破解，主线程通过 after 定时更新 UI
        self.brute_thread = threading.Thread(target=self._bruteforce_worker, args=(p, c, workers), daemon=True)
        self.brute_thread.start()
        self.root.after(150, self._poll_bruteforce)

    def stop_bruteforce(self):
        if self.brute_thread and self.brute_thread.is_alive():
            self.brute_stop_flag.set()
            self.brute_status.config(text="正在停止，请稍候...")
        else:
            self.brute_status.config(text="没有正在运行的破解任务")

    def _bruteforce_worker(self, p_bits_str: str, c_bits_str: str, workers: int):
        # 将任务分片，让多个线程工作（每个线程处理一段 key 范围）
        total = 1024
        chunk = total // workers
        ranges = []
        for i in range(workers):
            a = i * chunk
            b = total if i == workers - 1 else (i + 1) * chunk
            ranges.append((a, b))

        p_bits = str_to_bits(p_bits_str)
        c_bits = str_to_bits(c_bits_str)

        # 内部工作函数
        def work_range(a_b):
            a, b = a_b
            found_local = []
            for k in range(a, b):
                if self.brute_stop_flag.is_set():
                    break
                key_str = format(k, '010b')
                k1, k2, _ = generate_keys(str_to_bits(key_str))
                out_bits, _ = encrypt_block(p_bits, k1, k2, verbose=False)
                if bits_to_str(out_bits) == bits_to_str(c_bits):
                    found_local.append(key_str)
                # update global progress (线程安全简单处理)
                # 我们只做原子式的增加（Python GIL 下整数 += 足够用于进度）
                self.brute_progress += 1
            return found_local

        # 使用 ThreadPoolExecutor 来并行工作（每个 worker 为一个 task）
        found_all = []
        try:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futures = []
                for r in ranges:
                    futures.append(ex.submit(work_range, r))
                for f in futures:
                    if self.brute_stop_flag.is_set():
                        break
                    res = f.result()
                    if res:
                        found_all.extend(res)
        except Exception as e:
            # 将异常显示到输出
            self.brute_output.insert(tk.END, f"发生错误：{e}\n")
        # 完成
        self.brute_found_keys = found_all
        self.brute_end_time = time.perf_counter()

    def _poll_bruteforce(self):
        # 更新进度 UI
        self.progress['value'] = min(1024, self.brute_progress)
        elapsed = time.perf_counter() - getattr(self, 'brute_start_time', time.perf_counter())
        self.time_label.config(text=f"用时: {elapsed:.3f} 秒")
        # 展示已找到的 key（实时）
        if self.brute_found_keys:
            self.brute_output.delete('1.0', tk.END)
            self.brute_output.insert(tk.END, "已找到密钥（可能多个）：\n")
            for k in self.brute_found_keys:
                self.brute_output.insert(tk.END, k + "\n")
            self.brute_status.config(text=f"已找到 {len(self.brute_found_keys)} 个密钥")
        # 检查线程是否结束
        if self.brute_thread and not self.brute_thread.is_alive():
            # 完成
            total_elapsed = getattr(self, 'brute_end_time', time.perf_counter()) - getattr(self, 'brute_start_time', time.perf_counter())
            if self.brute_found_keys:
                self.brute_output.insert(tk.END, f"\n破解完成，用时 {self.brute_end_time - self.brute_start_time:.3f} 秒\n")
                self.brute_status.config(text=f"破解完成，共找到 {len(self.brute_found_keys)} 个密钥")
            else:
                self.brute_output.insert(tk.END, f"\n未找到匹配密钥（在{self.brute_progress}次尝试后结束）。用时 {time.perf_counter() - self.brute_start_time:.3f} 秒\n")
                self.brute_status.config(text="破解完成，未找到匹配密钥")
            self.start_btn.state(['!disabled'])
            return
        # 尚未结束，继续 polling
        self.root.after(150, self._poll_bruteforce)


def main():
    root = tk.Tk()
    app = SDesApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()