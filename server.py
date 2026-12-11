import os
import json
import time
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    cv2 = None
    CV2_AVAILABLE = False

try:
    from pyzbar.pyzbar import decode as decode_barcodes
    PYZBAR_AVAILABLE = True
except ImportError:
    decode_barcodes = None
    PYZBAR_AVAILABLE = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "shop.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "templates"), exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SHOPGO_SECRET_KEY", "shop-and-go-laptop-secret-key-2026")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB

# In-memory live trolley & scanner state
live_cart = []
scan_mode = {"mode": "add", "target": ""}
last_scan_tracker = {"barcode": None, "timestamp": 0.0}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def log_event(event_type, details, ip_address="127.0.0.1"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = None
    try:
        conn = get_db_connection()
        conn.execute(
            "INSERT INTO audit_logs (timestamp, event_type, details, ip_address) VALUES (?, ?, ?, ?)",
            (timestamp, event_type, details, ip_address or "127.0.0.1"),
        )
        conn.commit()
    except Exception as exc:
        print(f"[Audit Log Error] {exc}")
    finally:
        if conn:
            conn.close()


def init_db():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                barcode TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                name_mm TEXT NOT NULL,
                price REAL NOT NULL DEFAULT 0,
                location TEXT NOT NULL,
                location_mm TEXT NOT NULL,
                stock INTEGER NOT NULL DEFAULT 10
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                slip_filename TEXT NOT NULL,
                items_summary TEXT NOT NULL,
                total_amount REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'PENDING',
                client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
                shift_closed INTEGER NOT NULL DEFAULT 0
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1'
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )

        existing_admin = cursor.execute("SELECT id FROM admins WHERE username = ?", ("admin",)).fetchone()
        if not existing_admin:
            cursor.execute(
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash("admin123")),
            )

        product_count = cursor.execute("SELECT COUNT(*) AS cnt FROM products").fetchone()["cnt"]
        if product_count == 0:
            sample_products = [
                ("8850001000011", "Coffee", "ကော်ဖီ", 2500, "Line 1 - Beverage", "လိုင်း ၁ - အဖျော်ယမကာတန်း", 25),
                ("8850001000028", "Shirt", "အင်္ကျီ", 12000, "Line 2 - Apparel", "လိုင်း ၂ - အဝတ်အထည်တန်း", 15),
                ("8850001000035", "MAMA Noodles", "မားမားခေါက်ဆွဲ", 1200, "Line 3 - Instant Food", "လိုင်း ၃ - ခေါက်ဆွဲတန်း", 40),
                ("8850001000042", "Notebook", "မှတ်စုစာအုပ်", 3000, "Line 4 - Stationery", "လိုင်း ၄ - စာရေးကိရိယာတန်း", 30),
            ]
            cursor.executemany(
                """
                INSERT INTO products (barcode, name, name_mm, price, location, location_mm, stock)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                sample_products,
            )

        conn.commit()
    except Exception as exc:
        print(f"[DB Init Error] {exc}")
    finally:
        if conn:
            conn.close()


# Ensure DB tables exist when imported by Gunicorn on Render
init_db()


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/admin/live_data") or request.is_json:
                return jsonify({"status": "error", "message": "Unauthorized"}), 401
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)

    return decorated_function


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def to_myanmar_digits(value):
    en_to_mm = {
        "0": "၀",
        "1": "၁",
        "2": "၂",
        "3": "၃",
        "4": "၄",
        "5": "၅",
        "6": "၆",
        "7": "၇",
        "8": "၈",
        "9": "၉",
    }
    return "".join(en_to_mm.get(ch, ch) for ch in str(value))


def get_cart_payload():
    total = sum(float(item.get("price", 0)) for item in live_cart)
    formatted_total = f"{total:,.0f}"
    return {
        "items": live_cart,
        "total": total,
        "total_mm": to_myanmar_digits(formatted_total),
    }


def process_scanned_barcode(barcode_value, source_ip="127.0.0.1"):
    global last_scan_tracker, scan_mode

    code = str(barcode_value).strip()
    if not code:
        return {"status": "error", "message": "Empty barcode"}

    now = datetime.now().timestamp()
    if last_scan_tracker["barcode"] == code and (now - last_scan_tracker["timestamp"]) < 1.5:
        return {"status": "ignored", "message": "Duplicate scan ignored"}

    last_scan_tracker["barcode"] = code
    last_scan_tracker["timestamp"] = now

    conn = None
    try:
        conn = get_db_connection()
        product = conn.execute("SELECT * FROM products WHERE barcode = ?", (code,)).fetchone()

        if not product:
            log_event("UNKNOWN_BARCODE", f"Scanned unregistered barcode: {code}", source_ip)
            return {"status": "not_found", "message": f"Unknown barcode: {code}"}

        price_val = float(product["price"] or 0)
        current_mode = scan_mode.get("mode", "add")
        target_name = scan_mode.get("target", "")

        if current_mode == "remove":
            remove_index = -1
            for idx, item in enumerate(live_cart):
                item_code = str(item.get("barcode", "")).strip()
                item_name = str(item.get("name", "")).strip()
                item_name_mm = str(item.get("name_mm", "")).strip()
                if item_code == code or (target_name and target_name in (item_name, item_name_mm)):
                    remove_index = idx
                    break

            if remove_index != -1:
                removed_item = live_cart.pop(remove_index)
                conn.execute(
                    "UPDATE products SET stock = stock + 1 WHERE barcode = ?",
                    (removed_item.get("barcode", code),),
                )
                conn.commit()
                log_event(
                    "SCAN_REMOVE",
                    f"Removed {removed_item.get('name')} ({code}) via barcode scan",
                    source_ip,
                )
                scan_mode = {"mode": "add", "target": ""}
                return {"status": "removed", "product_name": removed_item.get("name")}

            scan_mode = {"mode": "add", "target": ""}
            return {"status": "not_in_cart", "message": "Item not found in cart"}

        if product["stock"] <= 0:
            log_event("OUT_OF_STOCK", f"Attempted to scan out-of-stock item: {product['name']} ({code})", source_ip)
            return {"status": "out_of_stock", "message": f"{product['name']} is out of stock"}

        live_cart.append(
            {
                "id": product["id"],
                "barcode": product["barcode"],
                "name": product["name"],
                "name_en": product["name"],
                "name_mm": product["name_mm"],
                "price": price_val,
                "location": product["location"],
                "location_mm": product["location_mm"],
            }
        )

        conn.execute("UPDATE products SET stock = stock - 1 WHERE barcode = ?", (code,))
        conn.commit()
        log_event("SCAN_ADD", f"Added {product['name']} ({code}) - {price_val:,.0f} MMK", source_ip)
        return {"status": "added", "product_name": product["name"]}
    finally:
        if conn:
            conn.close()


# ==================== CUSTOMER & PUBLIC ROUTES ====================


@app.route("/")
def mobile_cart():
    return render_template("mobile_cart.html")


@app.route("/search_product")
def search_product():
    q = (request.args.get("q") or "").strip()
    conn = None
    try:
        conn = get_db_connection()
        if not q:
            rows = conn.execute("SELECT * FROM products ORDER BY id ASC LIMIT 20").fetchall()
        else:
            like_q = f"%{q}%"
            rows = conn.execute(
                """
                SELECT * FROM products
                WHERE barcode LIKE ? OR name LIKE ? OR name_mm LIKE ? OR location LIKE ? OR location_mm LIKE ?
                ORDER BY id ASC
                """,
                (like_q, like_q, like_q, like_q, like_q),
            ).fetchall()
    finally:
        if conn:
            conn.close()

    results = []
    for r in rows:
        price_num = float(r["price"] or 0)
        price_fmt = f"{price_num:,.0f}"
        results.append(
            {
                "id": r["id"],
                "barcode": r["barcode"],
                "name": r["name"],
                "name_en": r["name"],
                "name_mm": r["name_mm"],
                "price": price_num,
                "price_mm": to_myanmar_digits(price_fmt),
                "location": r["location"],
                "location_mm": r["location_mm"],
                "stock": r["stock"],
            }
        )
    return jsonify(results)


@app.route("/cart_data")
def cart_data():
    return jsonify(get_cart_payload())


@app.route("/set_scan_mode", methods=["POST"])
def set_scan_mode():
    global scan_mode
    data = request.get_json(silent=True) or {}
    mode = (data.get("mode") or "add").strip().lower()
    target = (data.get("target") or "").strip()

    if mode not in ("add", "remove"):
        mode = "add"

    scan_mode = {"mode": mode, "target": target if mode == "remove" else ""}
    return jsonify({"status": "success", "scan_mode": scan_mode})


@app.route("/scan_barcode", methods=["POST"])
def scan_barcode_api():
    data = request.get_json(silent=True) or {}
    barcode_val = (data.get("barcode") or "").strip()
    if not barcode_val:
        return jsonify({"status": "error", "message": "Barcode is required"}), 400

    client_ip = request.remote_addr or "127.0.0.1"
    result = process_scanned_barcode(barcode_val, client_ip)
    return jsonify(
        {
            "status": "success",
            "barcode": barcode_val,
            "result": result,
            "scan_mode": scan_mode,
            "cart": get_cart_payload(),
        }
    )


@app.route("/submit_payment", methods=["POST"])
def submit_payment():
    if not live_cart:
        return jsonify({"status": "error", "message": "ဈေးဝယ်လှည်းထဲတွင် ပစ္စည်းမရှိသေးပါ။"})

    if "slip" not in request.files:
        return jsonify({"status": "error", "message": "ငွေလွှဲစလစ် ဓာတ်ပုံ ရွေးချယ်ပေးပါ။"})

    file = request.files["slip"]
    if not file or file.filename == "":
        return jsonify({"status": "error", "message": "ဖိုင်နာမည် မမှန်ကန်ပါ။"})

    if not allowed_file(file.filename):
        return jsonify({"status": "error", "message": "PNG, JPG, JPEG, GIF, WEBP ဖိုင်များသာ တင်နိုင်ပါသည်။"})

    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = secure_filename(file.filename)
    stored_filename = f"{timestamp_str}_{safe_name}"
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_filename)
    file.save(save_path)

    total_amount = sum(float(item.get("price", 0)) for item in live_cart)
    items_json = json.dumps(live_cart, ensure_ascii=False)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    client_ip = request.remote_addr or "127.0.0.1"

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO payments (timestamp, slip_filename, items_summary, total_amount, status, client_ip, shift_closed)
            VALUES (?, ?, ?, ?, 'PENDING', ?, 0)
            """,
            (created_at, stored_filename, items_json, total_amount, client_ip),
        )
        payment_id = cursor.lastrowid
        conn.commit()
    finally:
        if conn:
            conn.close()

    log_event("PAYMENT_SUBMITTED", f"Slip #{payment_id} uploaded ({total_amount:,.0f} MMK)", client_ip)

    return jsonify(
        {
            "status": "success",
            "payment_id": payment_id,
            "message": "ငွေလွှဲစလစ် တင်သွင်းပြီးပါပြီ။ Admin အတည်ပြုချက်ကို စောင့်ဆိုင်းနေပါသည်။",
        }
    )


@app.route("/check_payment_status/<int:payment_id>")
def check_payment_status(payment_id):
    conn = None
    try:
        conn = get_db_connection()
        row = conn.execute("SELECT status FROM payments WHERE id = ?", (payment_id,)).fetchone()
    finally:
        if conn:
            conn.close()

    if not row:
        return jsonify({"status": "NOT_FOUND"}), 404

    return jsonify({"status": row["status"]})


def _blank_jpeg_bytes(text="Camera Not Available"):
    if CV2_AVAILABLE:
        try:
            import numpy as np
            img = np.zeros((240, 320, 3), dtype=np.uint8)
            img[:] = (30, 30, 30)
            cv2.putText(img, text, (28, 125), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (56, 189, 248), 2)
            ok, buf = cv2.imencode(".jpg", img)
            if ok:
                return buf.tobytes()
        except Exception:
            pass
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
        b"\xff\xdb\x00C\x00\x08\x06\x06\x07\x06\x05\x08\x07\x07\x07\t\t"
        b"\x08\n\x0c\x14\r\x0c\x0b\x0b\x0c\x19\x12\x13\x0f\x14\x1d\x1a"
        b"\x1f\x1e\x1d\x1a\x1c\x1c $.' \",#\x1c\x1c(7),01444\x1f'9=82<.342"
        b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xc4\x00"
        b"\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00"
        b"\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\xff\xda\x00\x08"
        b"\x01\x01\x00\x00?\x00\x7f\xff\xd9"
    )


def generate_camera_frames(client_ip="127.0.0.1"):
    if not CV2_AVAILABLE:
        fallback = _blank_jpeg_bytes("Cloud Mode - Browser Cam")
        try:
            while True:
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n" + fallback + b"\r\n"
                )
                time.sleep(1.5)
        except GeneratorExit:
            return

    cap = None
    try:
        cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        if not cap or not cap.isOpened():
            if cap:
                cap.release()
            cap = cv2.VideoCapture(0)

        if not cap or not cap.isOpened():
            fallback = _blank_jpeg_bytes("Camera Unavailable")
            while True:
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n" + fallback + b"\r\n"
                )
                time.sleep(1.0)

        while True:
            try:
                success, frame = cap.read()
                if not success or frame is None:
                    fallback = _blank_jpeg_bytes("No Frame")
                    yield (
                        b"--frame\r\n"
                        b"Content-Type: image/jpeg\r\n\r\n" + fallback + b"\r\n"
                    )
                    time.sleep(0.3)
                    continue

                if PYZBAR_AVAILABLE and decode_barcodes:
                    decoded_objects = decode_barcodes(frame)
                    for obj in decoded_objects:
                        barcode_data = obj.data.decode("utf-8", errors="ignore").strip()
                        if barcode_data:
                            try:
                                process_scanned_barcode(barcode_data, client_ip)
                            except Exception as scan_err:
                                print(f"[Scan Process Error] {scan_err}")

                        pts = obj.polygon
                        if pts:
                            xs = [p.x for p in pts]
                            ys = [p.y for p in pts]
                            cv2.rectangle(
                                frame,
                                (min(xs), min(ys)),
                                (max(xs), max(ys)),
                                (248, 189, 56),
                                2,
                            )

                ret, buffer = cv2.imencode(".jpg", frame)
                if not ret:
                    continue

                frame_bytes = buffer.tobytes()
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n" + frame_bytes + b"\r\n"
                )
            except GeneratorExit:
                break
            except Exception as frame_err:
                print(f"[Camera Frame Error] {frame_err}")
                continue
    except GeneratorExit:
        pass
    except Exception as cam_err:
        print(f"[Camera Init Error] {cam_err}")
        fallback = _blank_jpeg_bytes("Camera Error")
        try:
            while True:
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n" + fallback + b"\r\n"
                )
                time.sleep(1.0)
        except GeneratorExit:
            pass
    finally:
        if cap is not None:
            try:
                cap.release()
            except Exception:
                pass


@app.route("/video_feed")
def video_feed():
    client_ip = request.remote_addr or "127.0.0.1"
    return Response(
        generate_camera_frames(client_ip),
        mimetype="multipart/x-mixed-replace; boundary=frame",
    )


# ==================== ADMIN ROUTES ====================


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        conn = None
        try:
            conn = get_db_connection()
            admin_row = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
        finally:
            if conn:
                conn.close()

        if admin_row and check_password_hash(admin_row["password_hash"], password):
            session["admin_logged_in"] = True
            session["admin_username"] = admin_row["username"]
            log_event("ADMIN_LOGIN", f"Admin '{username}' logged in", request.remote_addr)
            return redirect(url_for("admin_dashboard"))

        error = "Username သို့မဟုတ် Password မှားယွင်းနေပါသည်။"
        log_event("ADMIN_LOGIN_FAILED", f"Failed login attempt for '{username}'", request.remote_addr)

    return render_template("admin_login.html", error=error)


@app.route("/admin/logout")
def admin_logout():
    username = session.get("admin_username", "admin")
    session.clear()
    log_event("ADMIN_LOGOUT", f"Admin '{username}' logged out", request.remote_addr)
    return redirect(url_for("admin_login"))


@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    conn = None
    try:
        conn = get_db_connection()

        revenue_row = conn.execute(
            "SELECT COALESCE(SUM(total_amount), 0) AS rev FROM payments WHERE status IN ('APPROVED', 'COMPLETED') AND shift_closed = 0"
        ).fetchone()
        total_revenue = float(revenue_row["rev"] or 0)

        pending_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM payments WHERE status = 'PENDING'"
        ).fetchone()
        pending_count = int(pending_row["cnt"] or 0)

        orders_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM payments WHERE status IN ('APPROVED', 'COMPLETED') AND shift_closed = 0"
        ).fetchone()
        total_orders = int(orders_row["cnt"] or 0)

        payments = [dict(r) for r in conn.execute("SELECT * FROM payments ORDER BY id DESC").fetchall()]
        items = [dict(r) for r in conn.execute("SELECT * FROM products ORDER BY id ASC").fetchall()]
        logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()]
    finally:
        if conn:
            conn.close()

    return render_template(
        "admindashboard.html",
        total_revenue=total_revenue,
        pending_count=pending_count,
        total_orders=total_orders,
        payments=payments,
        items=items,
        logs=logs,
    )


@app.route("/admin/live_data")
@admin_required
def admin_live_data():
    conn = None
    try:
        conn = get_db_connection()

        revenue_row = conn.execute(
            "SELECT COALESCE(SUM(total_amount), 0) AS rev FROM payments WHERE status IN ('APPROVED', 'COMPLETED') AND shift_closed = 0"
        ).fetchone()
        total_revenue = float(revenue_row["rev"] or 0)

        pending_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM payments WHERE status = 'PENDING'"
        ).fetchone()
        pending_count = int(pending_row["cnt"] or 0)

        orders_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM payments WHERE status IN ('APPROVED', 'COMPLETED') AND shift_closed = 0"
        ).fetchone()
        total_orders = int(orders_row["cnt"] or 0)

        payments = [dict(r) for r in conn.execute("SELECT * FROM payments ORDER BY id DESC").fetchall()]
        logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()]
        product_rows = conn.execute("SELECT barcode, stock FROM products").fetchall()
    finally:
        if conn:
            conn.close()

    stocks = {r["barcode"]: r["stock"] for r in product_rows}
    live_cart_total = sum(float(item.get("price", 0)) for item in live_cart)

    return jsonify(
        {
            "status": "success",
            "live_cart": live_cart,
            "live_cart_total": live_cart_total,
            "scan_mode": scan_mode,
            "total_revenue": total_revenue,
            "pending_count": pending_count,
            "total_orders": total_orders,
            "payments": payments,
            "logs": logs,
            "stocks": stocks,
        }
    )


@app.route("/admin/add_product", methods=["POST"])
@admin_required
def add_product():
    barcode = (request.form.get("barcode") or "").strip()
    name = (request.form.get("name") or "").strip()
    mm_name = (request.form.get("mm_name") or "").strip()
    price_raw = request.form.get("price") or "0"
    line = (request.form.get("line") or "").strip()
    mm_line = (request.form.get("mm_line") or "").strip()
    stock_raw = request.form.get("stock") or "0"

    if not barcode or not name:
        return redirect(url_for("admin_dashboard"))

    try:
        price = float(price_raw)
        stock = max(0, int(float(stock_raw)))
    except ValueError:
        return redirect(url_for("admin_dashboard"))

    conn = None
    try:
        conn = get_db_connection()
        cols = [c["name"] for c in conn.execute("PRAGMA table_info(products)").fetchall()]
        existing = conn.execute("SELECT id FROM products WHERE barcode = ?", (barcode,)).fetchone()

        if "name_mm" in cols and "location_mm" in cols:
            if existing:
                conn.execute(
                    """
                    UPDATE products
                    SET name = ?, name_mm = ?, price = ?, location = ?, location_mm = ?, stock = ?
                    WHERE barcode = ?
                    """,
                    (name, mm_name or name, price, line, mm_line or line, stock, barcode),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO products (barcode, name, name_mm, price, location, location_mm, stock)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (barcode, name, mm_name or name, price, line, mm_line or line, stock),
                )
        else:
            if existing:
                conn.execute(
                    "UPDATE products SET name = ?, price = ?, location = ?, stock = ? WHERE barcode = ?",
                    (name, price, line, stock, barcode),
                )
            else:
                conn.execute(
                    "INSERT INTO products (barcode, name, price, location, stock) VALUES (?, ?, ?, ?, ?)",
                    (barcode, name, price, line, stock),
                )

        conn.commit()
        log_event("SAVE_PRODUCT", f"Saved product {name} ({barcode}) - {price:,.0f} MMK", request.remote_addr)
    except Exception as exc:
        print(f"[Add Product Error] {exc}")
        return jsonify({"status": "error", "message": str(exc)}), 500
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/update_stock", methods=["POST"])
@admin_required
def update_stock():
    barcode = (request.form.get("barcode") or "").strip()
    stock_raw = request.form.get("stock")
    if not barcode or stock_raw is None:
        return jsonify({"status": "error", "message": "Invalid stock input"}), 400

    try:
        stock = max(0, int(float(stock_raw)))
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid stock number"}), 400

    conn = None
    try:
        conn = get_db_connection()
        conn.execute("UPDATE products SET stock = ? WHERE barcode = ?", (stock, barcode))
        conn.commit()
    finally:
        if conn:
            conn.close()

    log_event("UPDATE_STOCK", f"Set stock of {barcode} to {stock}", request.remote_addr)
    return jsonify({"status": "success", "barcode": barcode, "stock": stock})


@app.route("/admin/delete_product/<barcode>", methods=["POST"])
@admin_required
def delete_product(barcode):
    clean_code = str(barcode).strip()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        row = cursor.execute("SELECT name, name_mm FROM products WHERE barcode = ?", (clean_code,)).fetchone()
        if not row:
            return jsonify({"status": "error", "message": "Product not found in database."}), 404

        cursor.execute("DELETE FROM products WHERE barcode = ?", (clean_code,))
        conn.commit()
    finally:
        if conn:
            conn.close()

    log_event("DELETE_PRODUCT", f"Deleted product {row['name']} ({clean_code})", request.remote_addr)

    return jsonify(
        {
            "status": "success",
            "message": f"'{row['name']}' ({clean_code}) ကို Database ထဲမှ ဖျက်ပြီးပါပြီ။",
        }
    )


@app.route("/admin/approve_payment/<int:payment_id>", methods=["POST"])
@admin_required
def approve_payment(payment_id):
    conn = None
    try:
        conn = get_db_connection()
        payment = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            return jsonify({"status": "error", "message": "Payment not found."}), 404

        conn.execute("UPDATE payments SET status = 'APPROVED' WHERE id = ?", (payment_id,))
        conn.commit()
    finally:
        if conn:
            conn.close()

    live_cart.clear()

    log_event("APPROVE_PAYMENT", f"Approved Payment #{payment_id} ({payment['total_amount']:,.0f} MMK)", request.remote_addr)
    return jsonify({"status": "success", "message": f"Payment #{payment_id} ကို အတည်ပြုပြီးပါပြီ။"})


@app.route("/admin/reject_payment/<int:payment_id>", methods=["POST"])
@admin_required
def reject_payment(payment_id):
    conn = None
    try:
        conn = get_db_connection()
        payment = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            return jsonify({"status": "error", "message": "Payment not found."}), 404

        conn.execute("UPDATE payments SET status = 'REJECTED' WHERE id = ?", (payment_id,))
        conn.commit()
    finally:
        if conn:
            conn.close()

    log_event("REJECT_PAYMENT", f"Rejected Payment #{payment_id}", request.remote_addr)
    return jsonify({"status": "success", "message": f"Payment #{payment_id} ကို ငြင်းပယ်ပြီးပါပြီ။"})


@app.route("/admin/close_shift", methods=["POST"])
@admin_required
def close_shift():
    conn = None
    try:
        conn = get_db_connection()
        conn.execute(
            "UPDATE payments SET shift_closed = 1 WHERE status IN ('APPROVED', 'COMPLETED') AND shift_closed = 0"
        )
        conn.commit()
    finally:
        if conn:
            conn.close()

    log_event("CLOSE_SHIFT", "Closed current shift revenue counter", request.remote_addr)
    return jsonify({"status": "success", "message": "ယနေ့ shift ကို ပိတ်သိမ်းပြီး ရောင်းရငွေကို 0 MMK မှ ပြန်စပါပြီ။"})


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    print(f"Shop&Go Server running at http://127.0.0.1:{port}")
    print(f"Admin Dashboard: http://127.0.0.1:{port}/admin/login  (admin / admin123)")
    app.run(host="0.0.0.0", port=port, debug=False)
```[cite: 4]