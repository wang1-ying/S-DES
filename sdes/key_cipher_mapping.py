import tkinter as tk
from tkinter import ttk
import matplotlib
matplotlib.use('TkAgg')  # 使用TkAgg后端
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.pyplot as plt
from collections import Counter
from sdes_ref import encrypt_block  #  确保同目录下有 sdes_ref.py

# -----------------------------
# 计算 key->cipher 分布函数
# -----------------------------
def key_to_cipher_distribution(plaintext_bits):
    mapping = {}
    for key_int in range(1024):
        key_bits = format(key_int, '010b')
        cipher_bits = encrypt_block(plaintext_bits, key_bits)
        mapping[key_bits] = cipher_bits
    return mapping

# -----------------------------
# GUI 主类
# -----------------------------
class SDESVisualizer:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES 第五关 可视化展示系统")
        self.root.geometry("950x600")
        self.root.configure(bg="#F5F7FA")

        # 左侧控制面板
        self.left_frame = tk.Frame(root, width=200, bg="#E3E7ED", relief="groove", bd=2)
        self.left_frame.pack(side="left", fill="y", padx=5, pady=5)

        title = tk.Label(self.left_frame, text="明文选择", font=("微软雅黑", 14, "bold"), bg="#E3E7ED")
        title.pack(pady=10)

        self.plains = ['00000000', '10101010', '11111111', '01010101', '00110011']
        for p in self.plains:
            btn = ttk.Button(self.left_frame, text=f"明文 {p}", command=lambda x=p: self.update_chart(x))
            btn.pack(pady=5, fill="x", padx=10)

        # 右侧绘图区域
        self.right_frame = tk.Frame(root, bg="#F5F7FA")
        self.right_frame.pack(side="right", fill="both", expand=True)

        self.fig, self.ax = plt.subplots(figsize=(6,4))
        self.ax.set_title("点击左侧明文按钮开始分析", fontproperties="SimHei")
        self.ax.set_xlabel("每个密文对应的Key数量", fontproperties="SimHei")
        self.ax.set_ylabel("密文数量", fontproperties="SimHei")
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.right_frame)
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

        # 下方输出框
        self.output_text = tk.Text(self.right_frame, height=6, bg="#FFFFFF", font=("Consolas", 10))
        self.output_text.pack(fill="x", padx=10, pady=5)

    # -----------------------------
    # 更新图表
    # -----------------------------
    def update_chart(self, plaintext_bits):
        res = key_to_cipher_distribution(plaintext_bits)
        counts = Counter(res.values())
        freq = Counter(counts.values())

        # 清空画布
        self.ax.clear()
        # 绘制新图
        self.ax.bar(list(freq.keys()), list(freq.values()), color="#4C8BF5", edgecolor="black")
        self.ax.set_xlabel("每个密文对应的Key数量", fontproperties="SimHei")
        self.ax.set_ylabel("密文数量", fontproperties="SimHei")
        self.ax.set_title(f"明文 {plaintext_bits} 的 Key→Cipher 冲突分布", fontproperties="SimHei")
        self.ax.grid(True, linestyle='--', alpha=0.6)
        self.canvas.draw()

        # 更新文本框
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, f"【明文 {plaintext_bits} 的统计结果】\n\n")
        self.output_text.insert(tk.END, f"冲突分布统计：{dict(freq)}\n\n")
        avg_conflict = sum(k*v for k,v in freq.items()) / len(res)
        self.output_text.insert(tk.END, f"平均每个密文由 {avg_conflict:.2f} 个 key 生成。\n")
        self.output_text.insert(tk.END, "结论：密钥空间(1024) > 密文空间(256)，映射非一一对应。\n")

# -----------------------------
# 主入口
# -----------------------------
if __name__ == "__main__":
    root = tk.Tk()
    app = SDESVisualizer(root)
    root.mainloop()