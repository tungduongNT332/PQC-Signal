import customtkinter as ctk
from tkinter import filedialog, messagebox
from tkinter import font as tkfont
import base64
from datetime import datetime, timezone
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
import logging
import os
import sys
from core.crypto_engine import CryptoEngine
from core.file_handler import FileHandler
from pqcrypto.sign import ml_dsa_65
try:
    from PIL import Image, ImageEnhance, ImageFilter, ImageTk
except Exception:
    Image = None
    ImageEnhance = None
    ImageFilter = None
    ImageTk = None

# Cấu hình giao diện
ctk.set_appearance_mode("Light")
ctk.set_default_color_theme("blue")

# Bảng màu Light Mode hiện đại
APP_BG = "#050816"
SURFACE_BG = "#070B1D"
CARD_BG = "#111A30"
CARD_BG_ALT = "#0D1730"
CARD_BORDER = "#3CCBFF"
CARD_SHADOW = "#091126"
TEXT_PRIMARY = "#E8F7FF"
TEXT_MUTED = "#87BDE4"
ACCENT = "#246BFF"
ACCENT_DARK = "#1550D6"
INFO = "#30D5FF"
INFO_DARK = "#129BC4"
SUCCESS = "#19F6B2"
DANGER = "#FF4F9E"
WARNING = "#FFD166"
SECONDARY_HOVER = "#1A2F56"
ON_ACCENT = "#F3FBFF"
BRAND_GLOW = "#FF63E9"
PANEL_BG = "#0B1733"
PANEL_BG_ALT = "#0D1C3C"
ACTION_PANEL_BG = "#0A1630"
BACKGROUND_IMAGE_PARTS = ("ui", "assets", "app_background.png")
BACKGROUND_BLUR_RADIUS = 0
BACKGROUND_BRIGHTNESS = 1.08
BACKGROUND_TINT_COLOR = (6, 10, 24)
BACKGROUND_TINT_ALPHA = 0

LOG_FILE_PATH = os.path.join("logs", "app.log")
os.makedirs("logs", exist_ok=True)
SIGNATURES_DIR = "signatures"
os.makedirs(SIGNATURES_DIR, exist_ok=True)
logging.basicConfig(
    filename=LOG_FILE_PATH,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    encoding="utf-8",
    errors="strict",
)
LOGGER = logging.getLogger(__name__)


def _resource_path(*parts: str) -> str:
    if hasattr(sys, "_MEIPASS"):
        base_path = sys._MEIPASS
    else:
        base_path = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base_path, *parts)

# Font được tạo sau khi cửa sổ gốc khởi tạo (trong PQCApp.__init__)


class PQCApp(ctk.CTk):
    def _select_font_family(self) -> str:
        preferred = ["Inter", "Be Vietnam Pro", "Segoe UI Variable Display", "Segoe UI", "Arial"]
        try:
            available_fonts = {name.lower() for name in tkfont.families()}
            for family in preferred:
                if family.lower() in available_fonts:
                    return family
        except Exception:
            pass
        return "Segoe UI"

    def __init__(self):
        super().__init__()
        self._min_window_width = 1200
        self._min_window_height = 760
        self.title("Ứng dụng ký và xác minh tệp PQC (ML-DSA-65)")
        self.geometry("1280x820")
        self.minsize(self._min_window_width, self._min_window_height)
        self.resizable(True, True)
        try:
            self.state("zoomed")
        except Exception:
            pass
        self.configure(fg_color=APP_BG)

        # Font (phải tạo sau khi cửa sổ gốc đã tồn tại)
        font_family = self._select_font_family()
        self.font_title = ctk.CTkFont(family=font_family, size=34, weight="bold")
        self.font_sub = ctk.CTkFont(family=font_family, size=17, weight="bold")
        self.font_section = ctk.CTkFont(family=font_family, size=20, weight="bold")
        self.font_body = ctk.CTkFont(family=font_family, size=16, weight="bold")
        self.font_tab = ctk.CTkFont(family=font_family, size=18, weight="bold")
        self.font_result = ctk.CTkFont(family=font_family, size=28, weight="bold")
        self.font_badge = ctk.CTkFont(family=font_family, size=13, weight="bold")
        self.font_header_badge = ctk.CTkFont(family=font_family, size=20, weight="bold")
        self.font_brand = ctk.CTkFont(family=font_family, size=28, weight="bold")
        self.font_action = ctk.CTkFont(family=font_family, size=19, weight="bold")
        self.font_status = ctk.CTkFont(family=font_family, size=15, weight="bold")

        # --- BIẾN TRẠNG THÁI ---
        self.private_key = None
        self.private_key_fingerprint = None
        self.private_key_path = None
        self.file_to_sign = None

        self.public_key_verifier = None
        self.public_key_fingerprint = None
        self.public_key_path = None
        self.file_to_verify = None
        self.signature_to_verify = None
        self.signature_path = None
        self._background_source_image = None
        self._background_image_cache = {}
        self._background_photo = None
        self._background_resize_job = None
        self._background_last_size = (0, 0)
        self._tab_canvas_photo = None
        self._tab_canvas_item = None

        self._build_background()
        self._build_header()
        self._build_tabs()
        self.after(160, self._refresh_background_image)
        self._start_history_auto_refresh()

    def _build_background(self):
        self.surface_bg = ctk.CTkFrame(self, fg_color=SURFACE_BG)
        self.surface_bg.place(x=0, y=0, relwidth=1, relheight=1)
        self.background_label = ctk.CTkLabel(self.surface_bg, text="", fg_color="transparent")
        self.background_label.place(x=0, y=0, relwidth=1, relheight=1)

        self._load_background_image()
        self.after(80, self._refresh_background_image)
        self.bind("<Configure>", self._schedule_background_refresh, add="+")

        self.top_accent = ctk.CTkFrame(self, height=3, fg_color=ACCENT)
        self.top_accent.place(x=0, y=0, relwidth=1)

        self.surface_bg.lower()
        self.top_accent.lift()

    def _load_background_image(self):
        if Image is None:
            LOGGER.warning("Pillow (PIL) is unavailable; skipping app background image.")
            return

        image_path = _resource_path(*BACKGROUND_IMAGE_PARTS)
        if not os.path.exists(image_path):
            LOGGER.warning("Background image not found: %s", image_path)
            return

        try:
            self._background_source_image = Image.open(image_path).convert("RGB")
            self.surface_bg.configure(fg_color="transparent")
            LOGGER.info("Loaded app background image: %s", image_path)
        except Exception:
            LOGGER.exception("Failed to load app background image: %s", image_path)
            self._background_source_image = None

    def _schedule_background_refresh(self, _event=None):
        if self._background_source_image is None:
            return
        if self._background_resize_job:
            self.after_cancel(self._background_resize_job)
        self._background_resize_job = self.after(100, self._refresh_background_image)

    def _refresh_background_image(self):
        self._background_resize_job = None
        if self._background_source_image is None:
            return

        width = max(self.winfo_width(), self._min_window_width, 1)
        height = max(self.winfo_height(), self._min_window_height, 1)
        size = (width, height)
        same_size = size == self._background_last_size
        if not same_size:
            self._background_last_size = size

        cache_key = f"{width}x{height}"
        processed = self._background_image_cache.get(cache_key)
        if processed is None:
            resampling_lanczos = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.LANCZOS)
            processed = self._background_source_image.resize(size, resampling_lanczos)
            if ImageFilter is not None:
                processed = processed.filter(ImageFilter.GaussianBlur(BACKGROUND_BLUR_RADIUS))
            if ImageEnhance is not None:
                processed = ImageEnhance.Brightness(processed).enhance(BACKGROUND_BRIGHTNESS)
            overlay = Image.new("RGBA", size, BACKGROUND_TINT_COLOR + (BACKGROUND_TINT_ALPHA,))
            processed = Image.alpha_composite(processed.convert("RGBA"), overlay).convert("RGB")
            self._background_image_cache[cache_key] = processed
            if len(self._background_image_cache) > 6:
                oldest_key = next(iter(self._background_image_cache))
                if oldest_key != cache_key:
                    self._background_image_cache.pop(oldest_key, None)

        if (not same_size) or (self._background_photo is None):
            self._background_photo = ctk.CTkImage(light_image=processed, dark_image=processed, size=size)
            self.background_label.configure(image=self._background_photo)

        self._refresh_tabview_background(processed)

    def _refresh_tabview_background(self, window_image):
        if ImageTk is None or not hasattr(self, "tabview") or not hasattr(self.tabview, "_canvas"):
            return

        canvas = self.tabview._canvas
        tv_width = self.tabview.winfo_width()
        tv_height = self.tabview.winfo_height()
        if tv_width < 2 or tv_height < 2:
            return

        x = max(self.tabview.winfo_x(), 0)
        y = max(self.tabview.winfo_y(), 0)
        right = min(x + tv_width, window_image.width)
        bottom = min(y + tv_height, window_image.height)
        if right <= x or bottom <= y:
            return

        crop = window_image.crop((x, y, right, bottom))
        if crop.size != (tv_width, tv_height):
            resampling_lanczos = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.LANCZOS)
            crop = crop.resize((tv_width, tv_height), resampling_lanczos)

        self._tab_canvas_photo = ImageTk.PhotoImage(crop)
        if self._tab_canvas_item is None:
            self._tab_canvas_item = canvas.create_image(0, 0, anchor="nw", image=self._tab_canvas_photo)
            canvas.lower(self._tab_canvas_item)
        else:
            canvas.coords(self._tab_canvas_item, 0, 0)
            canvas.itemconfigure(self._tab_canvas_item, image=self._tab_canvas_photo)

    def _build_header(self):
        self.header_frame = ctk.CTkFrame(
            self,
            fg_color=PANEL_BG,
            corner_radius=18,
            border_width=1,
            border_color=CARD_BORDER,
        )
        self.header_frame.pack(fill="x", padx=14, pady=(10, 10))

        left = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        left.pack(side="left", fill="both", expand=True, padx=18, pady=14)

        right = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        right.pack(side="right", padx=18, pady=14)

        ctk.CTkLabel(
            left,
            text="Post-Quantum File Security",
            font=self.font_title,
            text_color="#9CEEFF",
        ).pack(anchor="w")
        ctk.CTkLabel(
            left,
            text="Sign and verify documents using NIST ML-DSA-65.",
            font=self.font_sub,
            text_color="#6EDCFF",
        ).pack(anchor="w", pady=(4, 0))

        badge = ctk.CTkFrame(
            right,
            fg_color=ACCENT,
            corner_radius=999,
            border_width=1,
            border_color="#8EDFFF",
        )
        badge.pack()
        ctk.CTkLabel(
            badge,
            text="ML-DSA-65",
            font=self.font_header_badge,
            text_color=ON_ACCENT,
        ).pack(padx=24, pady=12)

        ctk.CTkLabel(
            right,
            text="PQC-FileSigner",
            font=self.font_brand,
            text_color=BRAND_GLOW,
        ).pack(pady=(12, 0))

    def _build_tabs(self):
        self.tabview = ctk.CTkTabview(
            self,
            fg_color="transparent",
            corner_radius=14,
            border_width=0,
            border_color=CARD_BORDER,
            segmented_button_fg_color="#101B33",
            segmented_button_selected_color=ACCENT,
            segmented_button_selected_hover_color=ACCENT_DARK,
            segmented_button_unselected_color="#182746",
            segmented_button_unselected_hover_color="#22375F",
            text_color="#E8F7FF",
            text_color_disabled=TEXT_MUTED,
        )
        self.tabview.pack(padx=10, pady=(0, 10), fill="both", expand=True)

        self.tab_signer = self.tabview.add("Ký số")
        self.tab_verifier = self.tabview.add("Xác minh")
        self.tab_history = self.tabview.add("Lịch sử")
        self.tab_signer.configure(fg_color="transparent")
        self.tab_verifier.configure(fg_color="transparent")
        self.tab_history.configure(fg_color="transparent")
        try:
            self.tabview._segmented_button.configure(
                font=self.font_tab,
                height=46,
                corner_radius=14,
            )
        except Exception:
            pass

        self._setup_signer_tab()
        self._setup_verifier_tab()
        self._setup_history_tab()

    # ================= TAB KÝ SỐ =================
    def _setup_signer_tab(self):
        content = ctk.CTkFrame(self.tab_signer, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=6, pady=6)
        content.grid_columnconfigure(0, weight=1, uniform="signer_columns")
        content.grid_columnconfigure(1, weight=1, uniform="signer_columns")
        content.grid_rowconfigure(0, weight=0)
        content.grid_rowconfigure(1, weight=0)
        content.grid_rowconfigure(2, weight=1)

        keys_card_shadow = ctk.CTkFrame(
            content,
            fg_color="transparent",
            corner_radius=16,
            border_width=0,
        )
        keys_card_shadow.grid(row=0, column=0, padx=(0, 10), pady=(0, 10), sticky="new")

        frame_keys = ctk.CTkFrame(
            keys_card_shadow,
            fg_color=PANEL_BG,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_keys.pack(fill="both", expand=True, padx=(0, 2), pady=(0, 2))

        file_card_shadow = ctk.CTkFrame(
            content,
            fg_color="transparent",
            corner_radius=16,
            border_width=0,
        )
        file_card_shadow.grid(row=0, column=1, padx=(10, 0), pady=(0, 10), sticky="new")

        frame_file = ctk.CTkFrame(
            file_card_shadow,
            fg_color=PANEL_BG_ALT,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_file.pack(fill="both", expand=True, padx=(0, 2), pady=(0, 2))

        frame_action = ctk.CTkFrame(
            content,
            fg_color=ACTION_PANEL_BG,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_action.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 4))

        # Khối 1: Quản lý khóa
        ctk.CTkLabel(
            frame_keys,
            text="01  Quản lý khóa",
            font=self.font_section,
            text_color=TEXT_PRIMARY,
        ).pack(anchor="w", padx=16, pady=(14, 4))
        ctk.CTkLabel(
            frame_keys,
            text="Tạo cặp khóa hậu lượng tử mới hoặc tải khóa bí mật có sẵn.",
            font=self.font_body,
            text_color=TEXT_MUTED,
            wraplength=260,
            justify="left",
        ).pack(anchor="w", padx=16)

        btn_box = ctk.CTkFrame(frame_keys, fg_color="transparent")
        btn_box.pack(fill="x", padx=16, pady=(14, 10))

        self.btn_gen_keys = ctk.CTkButton(
            btn_box,
            text="Tạo cặp khóa mới",
            command=self.generate_keys,
            fg_color=ACCENT,
            hover_color=ACCENT_DARK,
            text_color=ON_ACCENT,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_gen_keys.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self.btn_load_keys = ctk.CTkButton(
            btn_box,
            text="Tải khóa bí mật",
            command=self.load_private_key,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_load_keys.pack(side="left", expand=True, fill="x", padx=(8, 0))

        self.lbl_signer_key_status = ctk.CTkLabel(
            frame_keys,
            text="Trạng thái: Đang chờ khóa bí mật...",
            text_color=WARNING,
            font=self.font_status,
        )
        self.lbl_signer_key_status.pack(anchor="w", padx=16, pady=(8, 12))

        self.btn_view_private_key_detail = ctk.CTkButton(
            frame_keys,
            text="Xem chi tiết khóa bí mật",
            command=self.show_private_key_detail,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=34,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_view_private_key_detail.pack(anchor="w", padx=16, pady=(0, 12))

        # Khối 2: Tệp mục tiêu
        ctk.CTkLabel(
            frame_file,
            text="02  Chọn tệp",
            font=self.font_section,
            text_color=TEXT_PRIMARY,
        ).pack(anchor="w", padx=16, pady=(14, 4))
        ctk.CTkLabel(
            frame_file,
            text="Chọn tệp cần ký. Hệ thống sẽ tạo tệp chữ ký .pqc_sig.",
            font=self.font_body,
            text_color=TEXT_MUTED,
            wraplength=260,
            justify="left",
        ).pack(anchor="w", padx=16)

        self.btn_select_file_sign = ctk.CTkButton(
            frame_file,
            text="Chọn tệp",
            command=self.select_file_to_sign,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_select_file_sign.pack(anchor="w", padx=16, pady=(12, 6))

        self.lbl_file_sign = ctk.CTkLabel(
            frame_file,
            text="Chưa chọn tệp",
            text_color=WARNING,
            font=self.font_status,
        )
        self.lbl_file_sign.pack(anchor="w", padx=16, pady=(0, 12))

        # Khối 3: Nút hành động
        self.btn_sign = ctk.CTkButton(
            frame_action,
            text="Ký tệp an toàn",
            command=self.sign_file,
            state="disabled",
            fg_color=ACCENT,
            hover_color=ACCENT_DARK,
            text_color=ON_ACCENT,
            text_color_disabled=ON_ACCENT,
            height=48,
            corner_radius=12,
            font=self.font_action,
        )
        self.btn_sign.pack(fill="x", padx=8, pady=(8, 10))

        self.btn_sign_many = ctk.CTkButton(
            frame_action,
            text="Ký nhiều tệp",
            command=self.sign_many_files,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=38,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_sign_many.pack(fill="x", padx=8, pady=(0, 10))

        self.btn_sign_folder = ctk.CTkButton(
            frame_action,
            text="Ký thư mục",
            command=self.sign_folder,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=38,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_sign_folder.pack(fill="x", padx=8, pady=(0, 10))

        ctk.CTkLabel(
            frame_action,
            text="Tất cả chữ ký .pqc_sig được lưu vào thư mục 'signatures/' tại thư mục ứng dụng",
            font=self.font_body,
            text_color=TEXT_MUTED,
        ).pack(pady=(0, 2))

    # --- LOGIC KÝ SỐ ---
    def generate_keys(self):
        try:
            pk, sk = CryptoEngine.generate_keypair()
            FileHandler.save_key("keys/public_key.bin", pk)
            FileHandler.save_key("keys/private_key.bin", sk)
            self.private_key = sk
            self.private_key_fingerprint = CryptoEngine.key_fingerprint(sk)
            self.private_key_path = os.path.abspath("keys/private_key.bin")
            self.lbl_signer_key_status.configure(
                text=f"Sẵn sàng: Đã tạo khóa mới | FP: {self.private_key_fingerprint}",
                text_color=SUCCESS,
            )
            self._check_signer_ready()
            messagebox.showinfo("Thành công", "Đã tạo cặp khóa hậu lượng tử mới thành công!")
            LOGGER.info("Tạo khóa mới thành công (FP: %s)", self.private_key_fingerprint)
        except Exception as e:
            LOGGER.exception("Tạo khóa thất bại")
            messagebox.showerror("Lỗi", f"Tạo khóa thất bại: {e}")

    def load_private_key(self):
        filepath = filedialog.askopenfilename(
            title="Chọn khóa bí mật",
            filetypes=[("Tệp BIN", "*.bin"), ("Tất cả tệp", "*.*")],
        )
        if filepath:
            try:
                self.private_key = FileHandler.load_key(filepath)
                self.private_key_fingerprint = CryptoEngine.key_fingerprint(self.private_key)
                self.private_key_path = filepath
                self.lbl_signer_key_status.configure(
                    text=f"Sẵn sàng: {os.path.basename(filepath)} | FP: {self.private_key_fingerprint}",
                    text_color=SUCCESS,
                )
                self._check_signer_ready()
                LOGGER.info("Tải khóa bí mật thành công: %s (FP: %s)", filepath, self.private_key_fingerprint)
            except Exception as e:
                LOGGER.exception("Tải khóa bí mật thất bại: %s", filepath)
                messagebox.showerror("Lỗi", f"Tải khóa thất bại: {e}")

    def select_file_to_sign(self):
        filepath = filedialog.askopenfilename(title="Chọn tệp cần ký")
        if filepath:
            self.file_to_sign = filepath
            self.lbl_file_sign.configure(
                text=f"Đã chọn: {os.path.basename(filepath)}",
                text_color=SUCCESS,
            )
            self._check_signer_ready()

    def _check_signer_ready(self):
        if self.private_key:
            self.btn_sign_many.configure(state="normal")
            self.btn_sign_folder.configure(state="normal")
            self.btn_view_private_key_detail.configure(state="normal")
        else:
            self.btn_sign_many.configure(state="disabled")
            self.btn_sign_folder.configure(state="disabled")
            self.btn_view_private_key_detail.configure(state="disabled")

        if self.private_key and self.file_to_sign:
            self.btn_sign.configure(state="normal")
        else:
            self.btn_sign.configure(state="disabled")

    def sign_file(self):
        try:
            data = FileHandler.read_binary(self.file_to_sign)
            signature = CryptoEngine.sign_data(self.private_key, data)
            signer_fingerprint = self.private_key_fingerprint or CryptoEngine.key_fingerprint(self.private_key)

            # Lưu .pqc_sig vào thư mục signatures/ của app
            os.makedirs(SIGNATURES_DIR, exist_ok=True)
            file_basename = os.path.basename(self.file_to_sign)
            sig_filename = f"{file_basename}.pqc_sig"
            sig_path = os.path.join(SIGNATURES_DIR, sig_filename)
            signature_bundle = FileHandler.build_signature_bundle(signature, data, signer_fingerprint)
            FileHandler.write_binary(sig_path, signature_bundle)

            messagebox.showinfo(
                "Thành công",
                f"Ký tệp thành công!\n\nTệp chữ ký: {sig_filename}\nThư mục: {os.path.abspath(SIGNATURES_DIR)}",
            )
            LOGGER.info("Ký tệp thành công: %s -> %s", self.file_to_sign, sig_path)

            # Đặt lại giao diện sau khi ký
            self.file_to_sign = None
            self.lbl_file_sign.configure(text="Vui lòng chọn tệp khác...", text_color=WARNING)
            self.btn_sign.configure(state="disabled")
        except Exception as e:
            LOGGER.exception("Ký tệp thất bại: %s", self.file_to_sign)
            messagebox.showerror("Lỗi", f"Ký tệp thất bại: {e}")

    def sign_many_files(self):
        if not self.private_key:
            messagebox.showerror("Lỗi", "Vui lòng tải khóa bí mật trước khi ký nhiều tệp.")
            return

        filepaths = filedialog.askopenfilenames(title="Chọn nhiều tệp cần ký")
        if not filepaths:
            return

        # Lưu tất cả .pqc_sig vào thư mục signatures/ của app
        os.makedirs(SIGNATURES_DIR, exist_ok=True)

        success_count = 0
        failed_items = []
        signer_fingerprint = self.private_key_fingerprint or CryptoEngine.key_fingerprint(self.private_key)

        for filepath in filepaths:
            try:
                data = FileHandler.read_binary(filepath)
                signature = CryptoEngine.sign_data(self.private_key, data)
                signature_bundle = FileHandler.build_signature_bundle(signature, data, signer_fingerprint)
                sig_filename = f"{os.path.basename(filepath)}.pqc_sig"
                sig_path = os.path.join(SIGNATURES_DIR, sig_filename)
                FileHandler.write_binary(sig_path, signature_bundle)
                success_count += 1
            except Exception as exc:
                failed_items.append(f"{os.path.basename(filepath)}: {exc}")

        LOGGER.info(
            "Ký nhiều tệp: thành công %s/%s, signatures_dir=%s",
            success_count,
            len(filepaths),
            SIGNATURES_DIR,
        )

        if failed_items:
            messagebox.showwarning(
                "Hoàn tất có lỗi",
                f"Đã ký thành công {success_count}/{len(filepaths)} tệp.\n"
                f"Lỗi đầu tiên: {failed_items[0]}\n\n"
                f"Thư mục chữ ký:\n{os.path.abspath(SIGNATURES_DIR)}",
            )
        else:
            messagebox.showinfo(
                "Thành công",
                f"Đã ký thành công {success_count} tệp.\n\nThư mục chữ ký:\n{os.path.abspath(SIGNATURES_DIR)}",
            )

    def sign_folder(self):
        if not self.private_key:
            self.lbl_signer_key_status.configure(
                text="Thiếu khóa bí mật để ký thư mục.",
                text_color=WARNING,
            )
            LOGGER.warning("Ký thư mục bị từ chối do chưa có khóa bí mật.")
            return

        folder_path = filedialog.askdirectory(title="Chọn thư mục cần ký")
        if not folder_path:
            return

        signer_fingerprint = self.private_key_fingerprint or CryptoEngine.key_fingerprint(self.private_key)

        try:
            folder_path = os.path.abspath(folder_path)
            # Lưu tất cả .pqc_sig vào thư mục signatures/ của app
            os.makedirs(SIGNATURES_DIR, exist_ok=True)

            all_files = []
            for root, _, files in os.walk(folder_path):
                for filename in files:
                    all_files.append(os.path.join(root, filename))

            sign_targets = [f for f in all_files if not f.lower().endswith(".pqc_sig")]

            success_count = 0
            failed_items = []

            for file_path in sorted(sign_targets):
                try:
                    data = FileHandler.read_binary(file_path)
                    signature = CryptoEngine.sign_data(self.private_key, data)
                    signature_bundle = FileHandler.build_signature_bundle(signature, data, signer_fingerprint)
                    sig_filename = f"{os.path.basename(file_path)}.pqc_sig"
                    sig_output_path = os.path.join(SIGNATURES_DIR, sig_filename)
                    FileHandler.write_binary(sig_output_path, signature_bundle)
                    success_count += 1
                except Exception as exc:
                    failed_items.append(f"{os.path.basename(file_path)}: {exc}")

            error_count = len(failed_items)
            has_issue = error_count > 0

            if has_issue:
                self.lbl_signer_key_status.configure(
                    text="Ký thư mục hoàn tất (có lỗi).",
                    text_color=WARNING,
                )
                self.lbl_file_sign.configure(
                    text=f"Ký thành công {success_count}/{len(sign_targets)} tệp.",
                    text_color=WARNING,
                )
                messagebox.showwarning(
                    "Hoàn tất có lỗi",
                    f"Đã ký thành công {success_count}/{len(sign_targets)} tệp.\n"
                    f"Lỗi đầu tiên: {failed_items[0]}\n\n"
                    f"Thư mục chữ ký:\n{os.path.abspath(SIGNATURES_DIR)}",
                )
            else:
                self.lbl_signer_key_status.configure(
                    text="Ký thư mục hoàn tất.",
                    text_color=SUCCESS,
                )
                self.lbl_file_sign.configure(
                    text=f"Đã ký thành công {success_count} tệp trong thư mục.",
                    text_color=SUCCESS,
                )
                messagebox.showinfo(
                    "Thành công",
                    f"Đã ký thành công {success_count} tệp trong thư mục.\n\n"
                    f"Thư mục chữ ký:\n{os.path.abspath(SIGNATURES_DIR)}",
                )

            LOGGER.info(
                "Ký thư mục hoàn tất: folder=%s, signatures_dir=%s, thành công=%s/%s",
                folder_path,
                SIGNATURES_DIR,
                success_count,
                len(sign_targets),
            )
        except Exception as exc:
            self.lbl_signer_key_status.configure(
                text="Lỗi ký thư mục.",
                text_color=DANGER,
            )
            self.lbl_file_sign.configure(
                text=f"Ký thư mục thất bại: {exc}",
                text_color=DANGER,
            )
            messagebox.showerror("Lỗi", f"Ký thư mục thất bại: {exc}")
            LOGGER.exception("Ký thư mục gặp lỗi: %s", folder_path)

    # ================= TAB XÁC MINH =================
    def _setup_verifier_tab(self):
        content = ctk.CTkFrame(self.tab_verifier, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=6, pady=6)
        content.grid_columnconfigure(0, weight=1)
        content.grid_columnconfigure(1, weight=1)
        content.grid_rowconfigure(0, weight=0)
        content.grid_rowconfigure(1, weight=0)
        content.grid_rowconfigure(2, weight=1)

        inputs_card_shadow = ctk.CTkFrame(
            content,
            fg_color="transparent",
            corner_radius=16,
            border_width=0,
        )
        inputs_card_shadow.grid(row=0, column=0, padx=(0, 10), pady=(0, 10), sticky="new")

        frame_inputs = ctk.CTkFrame(
            inputs_card_shadow,
            fg_color=PANEL_BG,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_inputs.pack(fill="both", expand=True, padx=(0, 2), pady=(0, 2))

        result_card_shadow = ctk.CTkFrame(
            content,
            fg_color="transparent",
            corner_radius=16,
            border_width=0,
        )
        result_card_shadow.grid(row=0, column=1, padx=(10, 0), pady=(0, 10), sticky="new")

        frame_result = ctk.CTkFrame(
            result_card_shadow,
            fg_color=PANEL_BG_ALT,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_result.pack(fill="both", expand=True, padx=(0, 2), pady=(0, 2))

        frame_action = ctk.CTkFrame(
            content,
            fg_color=ACTION_PANEL_BG,
            corner_radius=14,
            border_width=1,
            border_color=CARD_BORDER,
        )
        frame_action.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 4))

        # Khối nhập liệu
        ctk.CTkLabel(
            frame_inputs,
            text="01  Dữ liệu xác minh",
            font=self.font_section,
            text_color=TEXT_PRIMARY,
        ).pack(anchor="w", padx=16, pady=(14, 4))
        ctk.CTkLabel(
            frame_inputs,
            text="Cung cấp khóa công khai, tệp gốc và tệp chữ ký tương ứng.",
            font=self.font_body,
            text_color=TEXT_MUTED,
            wraplength=260,
            justify="left",
        ).pack(anchor="w", padx=16)

        row_key = ctk.CTkFrame(frame_inputs, fg_color="transparent")
        row_key.pack(fill="x", padx=16, pady=(14, 10))
        row_key.grid_columnconfigure(1, weight=1)

        self.btn_load_pub_key = ctk.CTkButton(
            row_key,
            text="Tải khóa công khai (.bin)",
            command=self.load_public_key,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_load_pub_key.grid(row=0, column=0, sticky="w")
        self.lbl_pub_key_status = ctk.CTkLabel(
            row_key,
            text="Thiếu khóa công khai",
            text_color=WARNING,
            font=self.font_status,
        )
        self.lbl_pub_key_status.grid(row=0, column=1, sticky="w", padx=10)

        self.btn_view_public_key_detail = ctk.CTkButton(
            row_key,
            text="Xem chi tiết khóa công khai",
            command=self.show_public_key_detail,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=30,
            corner_radius=8,
            font=self.font_status,
        )
        self.btn_view_public_key_detail.grid(row=1, column=0, sticky="w", pady=(6, 0))

        row_file = ctk.CTkFrame(frame_inputs, fg_color="transparent")
        row_file.pack(fill="x", padx=16, pady=(0, 10))
        row_file.grid_columnconfigure(1, weight=1)

        self.btn_select_file_verify = ctk.CTkButton(
            row_file,
            text="Chọn tệp gốc",
            command=self.select_file_to_verify,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_select_file_verify.grid(row=0, column=0, sticky="w")
        self.lbl_file_verify_status = ctk.CTkLabel(
            row_file,
            text="Thiếu tệp mục tiêu",
            text_color=WARNING,
            font=self.font_status,
        )
        self.lbl_file_verify_status.grid(row=0, column=1, sticky="w", padx=10)

        row_sig = ctk.CTkFrame(frame_inputs, fg_color="transparent")
        row_sig.pack(fill="x", padx=16, pady=(0, 14))
        row_sig.grid_columnconfigure(1, weight=1)

        self.btn_load_sig = ctk.CTkButton(
            row_sig,
            text="Tải chữ ký (.pqc_sig)",
            command=self.load_signature,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=36,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_load_sig.grid(row=0, column=0, sticky="w")
        self.lbl_sig_status = ctk.CTkLabel(
            row_sig,
            text="Thiếu chữ ký",
            text_color=WARNING,
            font=self.font_status,
        )
        self.lbl_sig_status.grid(row=0, column=1, sticky="w", padx=10)

        self.btn_view_signature_detail = ctk.CTkButton(
            row_sig,
            text="Xem chi tiết chữ ký",
            command=self.show_signature_detail,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=30,
            corner_radius=8,
            font=self.font_status,
        )
        self.btn_view_signature_detail.grid(row=1, column=0, sticky="w", pady=(6, 0))

        # Khối kết quả
        ctk.CTkLabel(
            frame_result,
            text="02  Kết quả toàn vẹn",
            font=self.font_section,
            text_color=TEXT_PRIMARY,
        ).pack(anchor="w", padx=16, pady=(14, 4))
        ctk.CTkLabel(
            frame_result,
            text="Trạng thái xác minh sẽ hiển thị tại đây sau khi kiểm tra.",
            font=self.font_body,
            text_color=TEXT_MUTED,
            wraplength=260,
            justify="left",
        ).pack(anchor="w", padx=16)

        self.lbl_verify_result = ctk.CTkLabel(
            frame_result,
            text="ĐANG CHỜ DỮ LIỆU",
            font=self.font_result,
            text_color=TEXT_MUTED,
        )
        self.lbl_verify_result.pack(expand=True, padx=16, pady=16)

        self.lbl_verify_detail = ctk.CTkLabel(
            frame_result,
            text="Tải đủ dữ liệu để bật chức năng xác minh.",
            font=self.font_body,
            text_color=TEXT_MUTED,
        )
        self.lbl_verify_detail.pack(pady=(0, 16))

        # Nút hành động
        self.btn_verify = ctk.CTkButton(
            frame_action,
            text="Kiểm tra toàn vẹn",
            command=self.verify_file,
            state="disabled",
            fg_color=INFO,
            hover_color=INFO_DARK,
            text_color=ON_ACCENT,
            text_color_disabled=ON_ACCENT,
            height=48,
            corner_radius=12,
            font=self.font_action,
        )
        self.btn_verify.pack(fill="x", padx=8, pady=(8, 10))

        self.btn_verify_many = ctk.CTkButton(
            frame_action,
            text="Xác minh nhiều tệp",
            command=self.verify_many_files,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=38,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_verify_many.pack(fill="x", padx=8, pady=(0, 10))

        self.btn_verify_folder = ctk.CTkButton(
            frame_action,
            text="Xác minh thư mục + xuất báo cáo",
            command=self.verify_folder,
            state="disabled",
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=38,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_verify_folder.pack(fill="x", padx=8, pady=(0, 10))

    def _get_pqcrypto_runtime_dict(self) -> dict:
        try:
            pqcrypto_version = version("pqcrypto")
        except PackageNotFoundError:
            pqcrypto_version = "Khong xac dinh"

        module_path = getattr(ml_dsa_65, "__file__", "Khong xac dinh")
        algo_name = getattr(ml_dsa_65, "ALGORITHM", "ml_dsa_65")
        pk_size = getattr(ml_dsa_65, "PUBLIC_KEY_SIZE", None)
        sk_size = getattr(ml_dsa_65, "SECRET_KEY_SIZE", None)
        sig_size = getattr(ml_dsa_65, "SIGNATURE_SIZE", None)

        return {
            "pqcrypto_version": pqcrypto_version,
            "algorithm_module": algo_name,
            "module_path": module_path,
            "public_key_size": pk_size,
            "secret_key_size": sk_size,
            "signature_size": sig_size,
        }

    def _get_pqcrypto_runtime_info(self) -> str:
        runtime = self._get_pqcrypto_runtime_dict()

        return (
            "=== THÔNG TIN THUẬT TOÁN PQC RUNTIME ===\n"
            f"Package pqcrypto version: {runtime['pqcrypto_version']}\n"
            f"Module thuật toán: {runtime['algorithm_module']}\n"
            f"Đường dẫn module: {runtime['module_path']}\n"
            f"PUBLIC_KEY_SIZE: {runtime['public_key_size']}\n"
            f"SECRET_KEY_SIZE: {runtime['secret_key_size']}\n"
            f"SIGNATURE_SIZE: {runtime['signature_size']}\n"
        )

    def _format_bytes_detail(self, title: str, payload: bytes, source_path: str | None = None) -> str:
        payload_sha256 = hashlib.sha256(payload).hexdigest()
        payload_hex = payload.hex()
        payload_b64 = base64.b64encode(payload).decode("ascii")
        fingerprint = CryptoEngine.key_fingerprint(payload)
        location = source_path if source_path else "Không rõ"

        return (
            f"=== {title} ===\n"
            f"Nguồn dữ liệu: {location}\n"
            f"Kích thước (bytes): {len(payload)}\n"
            f"SHA-256 đầy đủ: {payload_sha256}\n"
            f"Fingerprint (SHA-256 rút gọn): {fingerprint}\n\n"
            "----- HEX ĐẦY ĐỦ -----\n"
            f"{payload_hex}\n\n"
            "----- BASE64 ĐẦY ĐỦ -----\n"
            f"{payload_b64}\n"
        )

    def _open_detail_window(self, title: str, content: str):
        detail_window = ctk.CTkToplevel(self)
        detail_window.title(title)
        detail_window.geometry("1080x760")
        detail_window.configure(fg_color=APP_BG)

        body = ctk.CTkFrame(
            detail_window,
            fg_color=CARD_BG,
            corner_radius=12,
            border_width=1,
            border_color=CARD_BORDER,
        )
        body.pack(fill="both", expand=True, padx=12, pady=12)

        content_box = ctk.CTkTextbox(
            body,
            fg_color=CARD_BG_ALT,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=CARD_BORDER,
            corner_radius=10,
            wrap="none",
            font=ctk.CTkFont(family="Consolas", size=12),
        )
        content_box.pack(fill="both", expand=True, padx=12, pady=12)
        content_box.insert("1.0", content)
        content_box.see("1.0")

    def show_private_key_detail(self):
        if not self.private_key:
            messagebox.showerror("Lỗi", "Chưa có khóa bí mật để hiển thị.")
            return

        content = (
            f"{self._get_pqcrypto_runtime_info()}\n\n"
            f"{self._format_bytes_detail('CHI TIẾT KHÓA BÍ MẬT', self.private_key, self.private_key_path)}"
        )
        self._open_detail_window("Chi tiết khóa bí mật", content)

    def show_public_key_detail(self):
        if not self.public_key_verifier:
            messagebox.showerror("Lỗi", "Chưa có khóa công khai để hiển thị.")
            return

        content = (
            f"{self._get_pqcrypto_runtime_info()}\n\n"
            f"{self._format_bytes_detail('CHI TIẾT KHÓA CÔNG KHAI', self.public_key_verifier, self.public_key_path)}"
        )
        self._open_detail_window("Chi tiết khóa công khai", content)

    def show_signature_detail(self):
        if not self.signature_to_verify:
            messagebox.showerror("Lỗi", "Chưa có chữ ký để hiển thị.")
            return

        raw_blob = self.signature_to_verify
        raw_sha256 = hashlib.sha256(raw_blob).hexdigest()
        raw_hex = raw_blob.hex()
        raw_b64 = base64.b64encode(raw_blob).decode("ascii")

        signature_raw, metadata = FileHandler.extract_signature_and_metadata(raw_blob)
        signature_sha256 = hashlib.sha256(signature_raw).hexdigest()
        signature_hex = signature_raw.hex()
        signature_b64 = base64.b64encode(signature_raw).decode("ascii")

        metadata_json = json.dumps(metadata, ensure_ascii=False, indent=2)
        runtime_info = self._get_pqcrypto_runtime_info()
        signature_source = self.signature_path if self.signature_path else "Không rõ"

        content = (
            f"{runtime_info}\n\n"
            "=== CHI TIẾT TỆP CHỮ KÝ ĐÃ TẢI ===\n"
            f"Nguồn dữ liệu: {signature_source}\n"
            f"Kích thước blob chữ ký (bytes): {len(raw_blob)}\n"
            f"SHA-256 blob đầy đủ: {raw_sha256}\n\n"
            "----- METADATA PHÂN TÍCH ĐƯỢC -----\n"
            f"{metadata_json}\n\n"
            f"Kích thước chữ ký thực (bytes): {len(signature_raw)}\n"
            f"SHA-256 chữ ký thực đầy đủ: {signature_sha256}\n\n"
            "----- BLOB CHỮ KÝ HEX ĐẦY ĐỦ -----\n"
            f"{raw_hex}\n\n"
            "----- BLOB CHỮ KÝ BASE64 ĐẦY ĐỦ -----\n"
            f"{raw_b64}\n\n"
            "----- CHỮ KÝ THỰC HEX ĐẦY ĐỦ -----\n"
            f"{signature_hex}\n\n"
            "----- CHỮ KÝ THỰC BASE64 ĐẦY ĐỦ -----\n"
            f"{signature_b64}\n"
        )
        self._open_detail_window("Chi tiết chữ ký", content)

    # ================= TAB LỊCH SỬ =================
    def _setup_history_tab(self):
        container = ctk.CTkFrame(
            self.tab_history,
            fg_color=PANEL_BG,
            corner_radius=16,
            border_width=1,
            border_color=CARD_BORDER,
        )
        container.pack(fill="both", expand=True, padx=6, pady=6)
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(
            container,
            text="Nhật ký thao tác",
            font=self.font_section,
            text_color=TEXT_PRIMARY,
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(14, 4))

        ctk.CTkLabel(
            container,
            text="Theo dõi toàn bộ thao tác ký/xác minh và lỗi hệ thống.",
            font=self.font_body,
            text_color=TEXT_MUTED,
        ).grid(row=1, column=0, sticky="w", padx=16, pady=(0, 8))

        actions = ctk.CTkFrame(container, fg_color="transparent")
        actions.grid(row=2, column=0, sticky="e", padx=16, pady=(0, 8))

        self.btn_refresh_logs = ctk.CTkButton(
            actions,
            text="Làm mới",
            command=self.refresh_history_logs,
            fg_color=ACCENT,
            hover_color=ACCENT_DARK,
            text_color=ON_ACCENT,
            height=34,
            width=110,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_refresh_logs.pack(side="left", padx=(0, 8))

        self.btn_clear_logs = ctk.CTkButton(
            actions,
            text="Xóa nhật ký",
            command=self.clear_history_logs,
            fg_color="transparent",
            border_width=1,
            border_color=CARD_BORDER,
            text_color=TEXT_PRIMARY,
            hover_color=SECONDARY_HOVER,
            height=34,
            width=110,
            corner_radius=10,
            font=self.font_body,
        )
        self.btn_clear_logs.pack(side="left")

        self.txt_history = ctk.CTkTextbox(
            container,
            fg_color=PANEL_BG_ALT,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=CARD_BORDER,
            corner_radius=10,
            wrap="word",
            font=ctk.CTkFont(family="Consolas", size=12),
        )
        self.txt_history.grid(row=3, column=0, sticky="nsew", padx=16, pady=(4, 16))
        self.refresh_history_logs()

    def refresh_history_logs(self):
        try:
            if not os.path.exists(LOG_FILE_PATH):
                self._set_history_text("Chưa có nhật ký. Hãy thực hiện thao tác để bắt đầu ghi log.")
                return

            with open(LOG_FILE_PATH, "r", encoding="utf-8", errors="replace") as log_file:
                lines = log_file.readlines()

            if not lines:
                self._set_history_text("Nhật ký đang trống.")
                return

            recent_lines = lines[-500:]
            self._set_history_text("".join(recent_lines))
        except Exception as exc:
            self._set_history_text(f"Không thể đọc nhật ký: {exc}")

    def clear_history_logs(self):
        accepted = messagebox.askyesno(
            "Xóa nhật ký",
            "Bạn có chắc chắn muốn xóa toàn bộ nội dung nhật ký thao tác?",
        )
        if not accepted:
            return

        try:
            with open(LOG_FILE_PATH, "w", encoding="utf-8") as log_file:
                log_file.write("")
            self.refresh_history_logs()
            messagebox.showinfo("Thành công", "Đã xóa toàn bộ nhật ký.")
        except Exception as exc:
            messagebox.showerror("Lỗi", f"Không thể xóa nhật ký: {exc}")

    def _set_history_text(self, content: str):
        self.txt_history.delete("1.0", "end")
        self.txt_history.insert("1.0", content)
        self.txt_history.see("end")

    def _start_history_auto_refresh(self):
        self.after(3000, self._auto_refresh_history)

    def _auto_refresh_history(self):
        try:
            if hasattr(self, "tabview") and hasattr(self, "txt_history"):
                if self.tabview.get() == "Lịch sử":
                    self.refresh_history_logs()
        finally:
            self.after(3000, self._auto_refresh_history)

    # --- LOGIC XÁC MINH ---
    def load_public_key(self):
        filepath = filedialog.askopenfilename(
            title="Chọn khóa công khai",
            filetypes=[("Tệp BIN", "*.bin"), ("Tất cả tệp", "*.*")],
        )
        if filepath:
            try:
                self.public_key_verifier = FileHandler.load_key(filepath)
                self.public_key_fingerprint = CryptoEngine.key_fingerprint(self.public_key_verifier)
                self.public_key_path = filepath
                self.lbl_pub_key_status.configure(
                    text=f"{os.path.basename(filepath)} | FP: {self.public_key_fingerprint}",
                    text_color=SUCCESS,
                )
                self._check_verifier_ready()
                LOGGER.info("Tải khóa công khai thành công: %s (FP: %s)", filepath, self.public_key_fingerprint)
            except Exception as e:
                LOGGER.exception("Tải khóa công khai thất bại: %s", filepath)
                messagebox.showerror("Lỗi", f"Tải khóa thất bại: {e}")

    def select_file_to_verify(self):
        filepath = filedialog.askopenfilename(title="Chọn tệp")
        if filepath:
            self.file_to_verify = filepath
            self.lbl_file_verify_status.configure(text=os.path.basename(filepath), text_color=SUCCESS)
            self._check_verifier_ready()

    def load_signature(self):
        filepath = filedialog.askopenfilename(
            title="Chọn chữ ký",
            filetypes=[("Chữ ký PQC", "*.pqc_sig"), ("Tất cả tệp", "*.*")],
        )
        if filepath:
            try:
                self.signature_to_verify = FileHandler.load_signature(filepath)
                self.signature_path = filepath
                _, metadata = FileHandler.extract_signature_and_metadata(self.signature_to_verify)
                suffix = " (legacy)" if metadata.get("legacy") else ""
                self.lbl_sig_status.configure(text=f"{os.path.basename(filepath)}{suffix}", text_color=SUCCESS)
                self._check_verifier_ready()
                LOGGER.info("Tải chữ ký thành công: %s", filepath)
            except Exception as e:
                LOGGER.exception("Tải chữ ký thất bại: %s", filepath)
                messagebox.showerror("Lỗi", f"Tải chữ ký thất bại: {e}")

    def _check_verifier_ready(self):
        if self.public_key_verifier:
            self.btn_verify_many.configure(state="normal")
            self.btn_verify_folder.configure(state="normal")
            self.btn_view_public_key_detail.configure(state="normal")
        else:
            self.btn_verify_many.configure(state="disabled")
            self.btn_verify_folder.configure(state="disabled")
            self.btn_view_public_key_detail.configure(state="disabled")

        if self.signature_to_verify:
            self.btn_view_signature_detail.configure(state="normal")
        else:
            self.btn_view_signature_detail.configure(state="disabled")

        if self.public_key_verifier and self.file_to_verify and self.signature_to_verify:
            self.btn_verify.configure(state="normal")
            self.lbl_verify_result.configure(text="SẴN SÀNG XÁC MINH", text_color=TEXT_PRIMARY)
        else:
            self.btn_verify.configure(state="disabled")

    def verify_file(self):
        try:
            data = FileHandler.read_binary(self.file_to_verify)
            signature_raw, metadata = FileHandler.extract_signature_and_metadata(self.signature_to_verify)

            expected_hash = metadata.get("file_sha256")
            if expected_hash:
                current_hash = FileHandler.sha256_hex(data)
                if current_hash.lower() != expected_hash.lower():
                    self.lbl_verify_result.configure(text="SAI TOÀN VẸN DỮ LIỆU", text_color=DANGER)
                    self.lbl_verify_detail.configure(
                        text="Hash tệp hiện tại không khớp hash đã ký. Tệp có thể đã bị thay đổi.",
                        text_color=DANGER,
                    )
                    LOGGER.warning("Xác minh thất bại do hash không khớp: %s", self.file_to_verify)
                    messagebox.showerror(
                        "Phát hiện giả mạo (Lớp 1 - SHA-256)",
                        "Hash tệp không khớp metadata chữ ký.\nTệp có thể đã bị chỉnh sửa.",
                    )
                    return

            is_valid = CryptoEngine.verify_data(self.public_key_verifier, data, signature_raw)

            if is_valid:
                self.lbl_verify_result.configure(text="CHỮ KÝ HỢP LỆ", text_color=SUCCESS)
                self.lbl_verify_detail.configure(
                    text=(
                        f"Thuật toán: {metadata.get('algorithm', 'Không rõ')} | "
                        f"Ký lúc (UTC): {metadata.get('created_at_utc', 'Không rõ')}"
                    ),
                    text_color=SUCCESS,
                )
                messagebox.showinfo(
                    "Đã xác minh",
                    "Chữ ký số HỢP LỆ.\nTính toàn vẹn dữ liệu được đảm bảo.",
                )
                LOGGER.info("Xác minh thành công: %s", self.file_to_verify)
            else:
                self.lbl_verify_result.configure(text="CHỮ KÝ KHÔNG HỢP LỆ", text_color=DANGER)
                self.lbl_verify_detail.configure(
                    text="Dữ liệu, chữ ký hoặc khóa công khai không khớp.",
                    text_color=DANGER,
                )
                messagebox.showerror(
                    "Xác minh thất bại (Lớp 2 - ML-DSA-65)",
                    "Chữ ký KHÔNG HỢP LỆ.\nTệp có thể đã bị chỉnh sửa hoặc dùng sai khóa.",
                )
                LOGGER.warning("Xác minh thất bại: %s", self.file_to_verify)
        except Exception as e:
            self.lbl_verify_result.configure(text="LỖI XÁC MINH", text_color=WARNING)
            self.lbl_verify_detail.configure(
                text="Có lỗi trong quá trình xử lý tệp hoặc chữ ký.",
                text_color=WARNING,
            )
            LOGGER.exception("Xác minh gặp lỗi: %s", self.file_to_verify)
            messagebox.showerror("Lỗi", f"Quá trình xác minh gặp lỗi: {e}")

    def _evaluate_file_verification(self, file_path: str) -> dict:
        # Tìm .pqc_sig trong thư mục signatures/ của app
        sig_filename = f"{os.path.basename(file_path)}.pqc_sig"
        sig_path = os.path.join(SIGNATURES_DIR, sig_filename)
        result = {
            "file_path": file_path,
            "signature_path": sig_path,
            "status": "LOI_XU_LY",
            "status_detail": "",
            "file_size_bytes": None,
            "file_sha256": None,
            "signature_blob_size_bytes": None,
            "signature_blob_sha256": None,
            "signature_raw_size_bytes": None,
            "signature_raw_sha256": None,
            "metadata": None,
        }

        try:
            data = FileHandler.read_binary(file_path)
            result["file_size_bytes"] = len(data)
            result["file_sha256"] = FileHandler.sha256_hex(data)

            if not os.path.exists(sig_path):
                result["status"] = "THIEU_CHU_KY"
                result["status_detail"] = f"Không tìm thấy '{sig_filename}' trong thư mục signatures/."
                return result

            signature_blob = FileHandler.load_signature(sig_path)
            result["signature_blob_size_bytes"] = len(signature_blob)
            result["signature_blob_sha256"] = FileHandler.sha256_hex(signature_blob)

            signature_raw, metadata = FileHandler.extract_signature_and_metadata(signature_blob)
            result["signature_raw_size_bytes"] = len(signature_raw)
            result["signature_raw_sha256"] = FileHandler.sha256_hex(signature_raw)
            result["metadata"] = metadata

            expected_hash = metadata.get("file_sha256")
            if expected_hash and expected_hash.lower() != result["file_sha256"].lower():
                result["status"] = "SAI_TOAN_VEN_DU_LIEU"
                result["status_detail"] = "Hash tệp hiện tại không khớp hash trong metadata chữ ký."
                return result

            is_valid = CryptoEngine.verify_data(self.public_key_verifier, data, signature_raw)
            if is_valid:
                result["status"] = "HOP_LE"
                result["status_detail"] = "Chữ ký hợp lệ."
            else:
                result["status"] = "CHU_KY_KHONG_HOP_LE"
                result["status_detail"] = "Chữ ký không hợp lệ hoặc sai khóa công khai."
            return result
        except Exception as exc:
            result["status"] = "LOI_XU_LY"
            result["status_detail"] = str(exc)
            return result

    def _build_folder_report(self, folder_path: str, entries: list[dict], orphan_signature_files: list[dict]) -> tuple[str, dict]:
        status_summary = {
            "HOP_LE": 0,
            "THIEU_CHU_KY": 0,
            "SAI_TOAN_VEN_DU_LIEU": 0,
            "CHU_KY_KHONG_HOP_LE": 0,
            "LOI_XU_LY": 0,
        }
        for entry in entries:
            status = entry.get("status", "LOI_XU_LY")
            if status not in status_summary:
                status_summary[status] = 0
            status_summary[status] += 1

        runtime_info = self._get_pqcrypto_runtime_dict()
        report_generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        report_timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        os.makedirs(SIGNATURES_DIR, exist_ok=True)
        report_path = os.path.join(SIGNATURES_DIR, f"pqc_verify_report_{report_timestamp}.txt")

        summary = {
            "tong_so_tep_du_lieu": len(entries),
            "hop_le": status_summary.get("HOP_LE", 0),
            "thieu_chu_ky": status_summary.get("THIEU_CHU_KY", 0),
            "sai_toan_ven_du_lieu": status_summary.get("SAI_TOAN_VEN_DU_LIEU", 0),
            "chu_ky_khong_hop_le": status_summary.get("CHU_KY_KHONG_HOP_LE", 0),
            "loi_xu_ly": status_summary.get("LOI_XU_LY", 0),
            "chu_ky_mo_coi": len(orphan_signature_files),
        }

        issue_lines = []
        for entry in entries:
            rel_path = entry.get("relative_path") or entry.get("file_path")
            status = entry.get("status")
            if status == "THIEU_CHU_KY":
                sig_rel = entry.get("signature_relative_path") or f"{rel_path}.pqc_sig"
                issue_lines.append(f"- [Thiếu chữ ký] {rel_path} -> cần có {sig_rel}")
            elif status == "SAI_TOAN_VEN_DU_LIEU":
                issue_lines.append(f"- [Sai toàn vẹn dữ liệu] {rel_path} -> tệp hiện tại đã khác lúc ký")
            elif status == "CHU_KY_KHONG_HOP_LE":
                issue_lines.append(f"- [Chữ ký không hợp lệ] {rel_path} -> có thể sai khóa công khai hoặc chữ ký hỏng")
            elif status == "LOI_XU_LY":
                detail = entry.get("status_detail", "Không rõ")
                issue_lines.append(f"- [Lỗi xử lý] {rel_path} -> {detail}")

        for orphan in orphan_signature_files:
            orphan_rel = orphan.get("relative_path") or orphan.get("signature_path")
            issue_lines.append(f"- [Chữ ký mồ côi] {orphan_rel} -> không tìm thấy tệp gốc tương ứng")

        if not issue_lines:
            issue_lines.append("- Không phát hiện vấn đề cần xử lý.")

        detail_lines = []
        for entry in entries:
            rel_path = entry.get("relative_path") or entry.get("file_path")
            status = entry.get("status", "LOI_XU_LY")
            detail = entry.get("status_detail", "Không rõ")
            sig_rel = entry.get("signature_relative_path", "-")
            detail_lines.append(f"- Tệp: {rel_path}")
            detail_lines.append(f"  Trạng thái: {status}")
            detail_lines.append(f"  Chi tiết: {detail}")
            detail_lines.append(f"  Chữ ký: {sig_rel}")
            file_hash = entry.get("file_sha256")
            if file_hash:
                detail_lines.append(f"  SHA-256 tệp: {file_hash}")
            sig_hash = entry.get("signature_blob_sha256")
            if sig_hash:
                detail_lines.append(f"  SHA-256 blob chữ ký: {sig_hash}")
            detail_lines.append("")

        if orphan_signature_files:
            detail_lines.append("Các chữ ký mồ côi:")
            for orphan in orphan_signature_files:
                orphan_rel = orphan.get("relative_path") or orphan.get("signature_path")
                detail_lines.append(f"- {orphan_rel}")
            detail_lines.append("")

        report_lines = [
            "BAO CAO XAC MINH THU MUC - PQC FILE SIGNER",
            "=" * 72,
            f"Thoi gian tao (UTC): {report_generated_at}",
            f"Thu muc dich: {folder_path}",
            "",
            "THONG TIN XAC MINH",
            "-" * 72,
            f"Thuat toan: {runtime_info.get('algorithm_module')}",
            f"Phien ban pqcrypto: {runtime_info.get('pqcrypto_version')}",
            f"Public key path: {self.public_key_path}",
            f"Public key fingerprint: {self.public_key_fingerprint}",
            "",
            "TONG QUAN KET QUA",
            "-" * 72,
            f"Tong tep du lieu: {summary['tong_so_tep_du_lieu']}",
            f"Hop le: {summary['hop_le']}",
            f"Thieu chu ky: {summary['thieu_chu_ky']}",
            f"Sai toan ven du lieu: {summary['sai_toan_ven_du_lieu']}",
            f"Chu ky khong hop le: {summary['chu_ky_khong_hop_le']}",
            f"Loi xu ly: {summary['loi_xu_ly']}",
            f"Chu ky mo coi: {summary['chu_ky_mo_coi']}",
            "",
            "CAC VAN DE NGUOI XAC THUC CAN QUAN TAM",
            "-" * 72,
            *issue_lines,
            "",
            "CHI TIET TUNG TEP",
            "-" * 72,
            *detail_lines,
        ]

        with open(report_path, "w", encoding="utf-8") as report_file:
            report_file.write("\n".join(report_lines))

        return report_path, summary

    def verify_folder(self):
        if not self.public_key_verifier:
            self.lbl_verify_result.configure(text="THIẾU KHÓA CÔNG KHAI", text_color=WARNING)
            self.lbl_verify_detail.configure(
                text="Vui lòng tải khóa công khai trước khi xác minh thư mục.",
                text_color=WARNING,
            )
            LOGGER.warning("Xác minh thư mục bị từ chối do chưa có khóa công khai.")
            return

        folder_path = filedialog.askdirectory(title="Chọn thư mục cần xác minh")
        if not folder_path:
            return

        try:
            all_files = []
            for root, _, files in os.walk(folder_path):
                for filename in files:
                    all_files.append(os.path.join(root, filename))

            data_files = []
            for file_path in all_files:
                lower_path = file_path.lower()
                if lower_path.endswith(".pqc_sig"):
                    continue
                data_files.append(file_path)

            entries = []
            for file_path in sorted(data_files):
                entry = self._evaluate_file_verification(file_path)
                entry["relative_path"] = os.path.relpath(file_path, folder_path)
                sig_path = entry.get("signature_path")
                if sig_path:
                    entry["signature_relative_path"] = os.path.basename(sig_path)
                entries.append(entry)

            # Kiểm tra chữ ký mồ côi trong signatures/
            orphan_signature_files = []
            data_basenames = {os.path.basename(fp) for fp in data_files}
            if os.path.isdir(SIGNATURES_DIR):
                for fname in sorted(os.listdir(SIGNATURES_DIR)):
                    if not fname.lower().endswith(".pqc_sig"):
                        continue
                    original_basename = fname[:-8]  # bỏ .pqc_sig
                    if original_basename not in data_basenames:
                        orphan_signature_files.append(
                            {
                                "signature_path": os.path.join(SIGNATURES_DIR, fname),
                                "relative_path": fname,
                                "status": "CHU_KY_MO_COI",
                                "status_detail": "Không tìm thấy tệp gốc tương ứng trong thư mục xác minh.",
                            }
                        )

            report_path, summary = self._build_folder_report(folder_path, entries, orphan_signature_files)

            has_issue = (
                summary["thieu_chu_ky"]
                or summary["sai_toan_ven_du_lieu"]
                or summary["chu_ky_khong_hop_le"]
                or summary["loi_xu_ly"]
                or summary["chu_ky_mo_coi"]
            )

            if has_issue:
                self.lbl_verify_result.configure(text="ĐÃ XUẤT BÁO CÁO (CÓ VẤN ĐỀ)", text_color=WARNING)
                self.lbl_verify_detail.configure(
                    text=f"Báo cáo: {report_path}",
                    text_color=WARNING,
                )
            else:
                self.lbl_verify_result.configure(text="ĐÃ XUẤT BÁO CÁO (ỔN ĐỊNH)", text_color=SUCCESS)
                self.lbl_verify_detail.configure(
                    text=f"Báo cáo: {report_path}",
                    text_color=SUCCESS,
                )

            LOGGER.info(
                "Xác minh thư mục hoàn tất: folder=%s, report=%s, summary=%s",
                folder_path,
                report_path,
                summary,
            )
        except Exception as exc:
            self.lbl_verify_result.configure(text="LỖI XÁC MINH THƯ MỤC", text_color=DANGER)
            self.lbl_verify_detail.configure(
                text=f"Không thể tạo báo cáo: {exc}",
                text_color=DANGER,
            )
            LOGGER.exception("Xác minh thư mục gặp lỗi: %s", folder_path)

    def verify_many_files(self):
        if not self.public_key_verifier:
            messagebox.showerror("Lỗi", "Vui lòng tải khóa công khai trước khi xác minh nhiều tệp.")
            return

        filepaths = filedialog.askopenfilenames(title="Chọn nhiều tệp cần xác minh")
        if not filepaths:
            return

        valid_count = 0
        invalid_count = 0
        missing_sig_count = 0
        error_count = 0
        first_issue = None

        for filepath in filepaths:
            try:
                # Tìm .pqc_sig trong thư mục signatures/ của app
                sig_filename = f"{os.path.basename(filepath)}.pqc_sig"
                sig_path = os.path.join(SIGNATURES_DIR, sig_filename)
                if not os.path.exists(sig_path):
                    missing_sig_count += 1
                    if not first_issue:
                        first_issue = f"Thiếu chữ ký: {sig_filename}"
                    continue

                data = FileHandler.read_binary(filepath)
                signature_blob = FileHandler.load_signature(sig_path)
                signature_raw, metadata = FileHandler.extract_signature_and_metadata(signature_blob)

                expected_hash = metadata.get("file_sha256")
                if expected_hash and FileHandler.sha256_hex(data).lower() != expected_hash.lower():
                    invalid_count += 1
                    if not first_issue:
                        first_issue = f"Sai hash: {os.path.basename(filepath)}"
                    continue

                if CryptoEngine.verify_data(self.public_key_verifier, data, signature_raw):
                    valid_count += 1
                else:
                    invalid_count += 1
                    if not first_issue:
                        first_issue = f"Chữ ký không hợp lệ: {os.path.basename(filepath)}"
            except Exception as exc:
                error_count += 1
                if not first_issue:
                    first_issue = f"Lỗi {os.path.basename(filepath)}: {exc}"

        total = len(filepaths)
        LOGGER.info(
            "Xác minh nhiều tệp: hợp lệ=%s, không hợp lệ=%s, thiếu chữ ký=%s, lỗi=%s, tổng=%s",
            valid_count,
            invalid_count,
            missing_sig_count,
            error_count,
            total,
        )

        summary = (
            f"Tổng số tệp: {total}\n"
            f"Hợp lệ: {valid_count}\n"
            f"Không hợp lệ: {invalid_count}\n"
            f"Thiếu chữ ký: {missing_sig_count}\n"
            f"Lỗi xử lý: {error_count}"
        )
        if first_issue:
            summary += f"\n\nVấn đề đầu tiên: {first_issue}"

        if invalid_count or missing_sig_count or error_count:
            self.lbl_verify_result.configure(text="HOÀN TẤT CÓ LỖI", text_color=WARNING)
            self.lbl_verify_detail.configure(
                text=f"Hợp lệ {valid_count}/{total} tệp.",
                text_color=WARNING,
            )
            messagebox.showwarning("Kết quả xác minh hàng loạt", summary)
        else:
            self.lbl_verify_result.configure(text="TẤT CẢ HỢP LỆ", text_color=SUCCESS)
            self.lbl_verify_detail.configure(
                text=f"Đã xác minh hợp lệ {valid_count}/{total} tệp.",
                text_color=SUCCESS,
            )
            messagebox.showinfo("Kết quả xác minh hàng loạt", summary)
