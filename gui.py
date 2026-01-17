#!/usr/bin/env python3
import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path

from image_inspector import extract_metadata, detect_steganography, build_report


def run_analysis():
    image_path = Path(image_entry.get().strip())
    if not image_path.exists():
        messagebox.showerror("Image Inspector", "Select a valid image file.")
        return

    do_metadata = metadata_var.get()
    do_stego = stego_var.get()
    if not do_metadata and not do_stego:
        messagebox.showwarning("Image Inspector", "Select at least one analysis option.")
        return

    metadata = extract_metadata(image_path) if do_metadata else None
    stego = detect_steganography(image_path) if do_stego else None
    report = build_report(metadata, stego)

    output_path = output_entry.get().strip()
    if output_path:
        Path(output_path).write_text(report, encoding="utf-8")
        messagebox.showinfo("Image Inspector", f"Data saved in {output_path}")
    else:
        output_text.configure(state=tk.NORMAL)
        output_text.delete("1.0", tk.END)
        output_text.insert(tk.END, report)
        _apply_colors()
        output_text.configure(state=tk.DISABLED)


def browse_image():
    filename = filedialog.askopenfilename(
        title="Select image",
        filetypes=[
            ("Images", "*.jpg *.jpeg *.png *.tiff *.bmp"),
            ("All files", "*.*"),
        ],
    )
    if filename:
        image_entry.delete(0, tk.END)
        image_entry.insert(0, filename)


def browse_output():
    filename = filedialog.asksaveasfilename(
        title="Save report as",
        defaultextension=".txt",
        filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
    )
    if filename:
        output_entry.delete(0, tk.END)
        output_entry.insert(0, filename)


root = tk.Tk()
root.title("Image Inspector")
root.geometry("900x600")

frame = tk.Frame(root, padx=12, pady=12)
frame.pack(fill=tk.BOTH, expand=True)

image_label = tk.Label(frame, text="Image file")
image_label.grid(row=0, column=0, sticky="w")
image_entry = tk.Entry(frame, width=70)
image_entry.grid(row=1, column=0, sticky="we", pady=4)
image_button = tk.Button(frame, text="Browse", command=browse_image)
image_button.grid(row=1, column=1, padx=6)

options_label = tk.Label(frame, text="Options")
options_label.grid(row=2, column=0, sticky="w", pady=(10, 0))
metadata_var = tk.BooleanVar(value=True)
stego_var = tk.BooleanVar(value=True)
metadata_check = tk.Checkbutton(frame, text="Metadata", variable=metadata_var)
metadata_check.grid(row=3, column=0, sticky="w")
stego_check = tk.Checkbutton(frame, text="Steganography", variable=stego_var)
stego_check.grid(row=3, column=0, sticky="w", padx=(120, 0))

output_label = tk.Label(frame, text="Output file (optional)")
output_label.grid(row=4, column=0, sticky="w", pady=(10, 0))
output_entry = tk.Entry(frame, width=70)
output_entry.grid(row=5, column=0, sticky="we", pady=4)
output_button = tk.Button(frame, text="Browse", command=browse_output)
output_button.grid(row=5, column=1, padx=6)

run_button = tk.Button(frame, text="Run Analysis", command=run_analysis)
run_button.grid(row=6, column=0, sticky="w", pady=10)

output_text = tk.Text(frame, wrap=tk.NONE)
output_text.grid(row=7, column=0, columnspan=2, sticky="nsew", pady=(10, 0))
output_text.configure(state=tk.DISABLED)


def _apply_colors():
    output_text.tag_configure("section", foreground="#1b4f9c", font=("TkDefaultFont", 11, "bold"))
    output_text.tag_configure("divider", foreground="#1b4f9c")
    output_text.tag_configure("stego", foreground="#7b2cbf", font=("TkDefaultFont", 11, "bold"))
    for tag in ["section", "divider", "stego"]:
        output_text.tag_remove(tag, "1.0", tk.END)
    content = output_text.get("1.0", tk.END)
    lines = content.splitlines()
    index = 1
    for line in lines:
        start = f"{index}.0"
        end = f"{index}.end"
        if line == "Metadata":
            output_text.tag_add("section", start, end)
        elif line == "--------":
            output_text.tag_add("divider", start, end)
        elif line == "Steganography":
            output_text.tag_add("stego", start, end)
        elif line == "-------------":
            output_text.tag_add("divider", start, end)
        index += 1

frame.columnconfigure(0, weight=1)
frame.rowconfigure(7, weight=1)

root.mainloop()
