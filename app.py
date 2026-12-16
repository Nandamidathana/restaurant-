
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
import sqlite3
import os
import secrets
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", secrets.token_hex(32)
)

DATABASE = "restaurant.db"

ORDER_STATUSES = [
    "Pending",
    "Confirmed",
    "Preparing",
    "Out for Delivery",
    "Delivered",
    "Cancelled"
]


# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_tables():
    conn = get_db()

    # Existing authentication table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)

    # Add role to existing users table safely
    columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "role" not in columns:
        conn.execute("""
            ALTER TABLE users
            ADD COLUMN role TEXT NOT NULL DEFAULT 'customer'
        """)

    # Food items
    conn.execute("""
        CREATE TABLE IF NOT EXISTS foods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL NOT NULL,
            image_url TEXT,
            available INTEGER NOT NULL DEFAULT 1
        )
    """)

    # Cart
    conn.execute("""
        CREATE TABLE IF NOT EXISTS cart (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            food_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL DEFAULT 1,
            UNIQUE(user_id, food_id),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(food_id) REFERENCES foods(id)
        )
    """)

    # Orders
    conn.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            address TEXT NOT NULL,
            phone TEXT NOT NULL,
            total REAL NOT NULL,
            payment_method TEXT NOT NULL DEFAULT 'COD',
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Order items
    conn.execute("""
        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            food_id INTEGER,
            food_name TEXT NOT NULL,
            price REAL NOT NULL,
            quantity INTEGER NOT NULL,
            FOREIGN KEY(order_id) REFERENCES orders(id),
            FOREIGN KEY(food_id) REFERENCES foods(id)
                ON DELETE SET NULL
        )
    """)

    # Provision admin from environment variables.
    # Never expose public admin registration.
    admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    admin_password = os.environ.get("ADMIN_PASSWORD", "")

    if admin_email and admin_password:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?",
            (admin_email,)
        ).fetchone()

        if existing:
            conn.execute(
                "UPDATE users SET role = 'admin' WHERE id = ?",
                (existing["id"],)
            )
        else:
            conn.execute("""
                INSERT INTO users
                (fullname, email, phone, password, role)
                VALUES (?, ?, ?, ?, 'admin')
            """, (
                "HIMAJA Admin",
                admin_email,
                "0000000000",
                generate_password_hash(admin_password)
            ))

    conn.commit()
    conn.close()


# ---------------- SECURITY ----------------

def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


def valid_csrf():
    token = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token", "")

    return bool(token) and secrets.compare_digest(token, submitted)


def csrf_required():
    if not valid_csrf():
        abort(400, description="Invalid security token. Refresh and try again.")


# ---------------- AUTHENTICATION ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login first.")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            abort(403)

        return function(*args, **kwargs)
    return wrapper


@app.route("/")
def index():
    return redirect(url_for("home"))


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        csrf_required()

        fullname = request.form.get("fullname", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not all([fullname, email, phone, password, confirm]):
            flash("Please fill all fields.")
            return redirect(url_for("register"))

        if len(fullname) > 100 or len(phone) > 20:
            flash("Please check your name and phone number.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must have at least 8 characters.")
            return redirect(url_for("register"))

        if password != confirm:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        try:
            conn = get_db()
            conn.execute("""
                INSERT INTO users
                (fullname, email, phone, password, role)
                VALUES (?, ?, ?, ?, 'customer')
            """, (
                fullname,
                email,
                phone,
                generate_password_hash(password)
            ))
            conn.commit()
            conn.close()

            flash("Registration successful. Please login.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Email already registered.")
            return redirect(url_for("register"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        csrf_required()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["fullname"] = user["fullname"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_urlsafe(32)

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("home"))

        flash("Invalid email or password.")

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    csrf_required()
    session.clear()
    flash("Logged out successfully.")
    return redirect(url_for("login"))


# ---------------- CUSTOMER HOME ----------------

@app.route("/home")
@login_required
def home():

    search = request.args.get("search", "").strip()

    conn = get_db()

    if search:
        foods = conn.execute("""
            SELECT * FROM foods
            WHERE available = 1
            AND (name LIKE ? OR description LIKE ?)
            ORDER BY name
        """, (f"%{search}%", f"%{search}%")).fetchall()
    else:
        foods = conn.execute("""
            SELECT * FROM foods
            WHERE available = 1
            ORDER BY id DESC
        """).fetchall()

    conn.close()

    return render_template(
        "home.html",
        foods=foods,
        search=search
    )


# ---------------- CART ----------------

@app.route("/add-to-cart/<int:food_id>", methods=["POST"])
@login_required
def add_to_cart(food_id):

    csrf_required()

    conn = get_db()

    food = conn.execute("""
        SELECT * FROM foods
        WHERE id = ? AND available = 1
    """, (food_id,)).fetchone()

    if not food:
        conn.close()
        flash("Food item is unavailable.")
        return redirect(url_for("home"))

    existing = conn.execute("""
        SELECT id, quantity FROM cart
        WHERE user_id = ? AND food_id = ?
    """, (session["user_id"], food_id)).fetchone()

    if existing:
        conn.execute("""
            UPDATE cart SET quantity = quantity + 1
            WHERE id = ?
        """, (existing["id"],))
    else:
        conn.execute("""
            INSERT INTO cart (user_id, food_id, quantity)
            VALUES (?, ?, 1)
        """, (session["user_id"], food_id))

    conn.commit()
    conn.close()

    flash("Food added to cart.")
    return redirect(url_for("cart_view"))


@app.route("/cart")
@login_required
def cart_view():

    conn = get_db()

    items = conn.execute("""
        SELECT cart.id, cart.quantity,
               foods.id AS food_id,
               foods.name, foods.price,
               foods.image_url, foods.available,
               (cart.quantity * foods.price) AS subtotal
        FROM cart
        JOIN foods ON cart.food_id = foods.id
        WHERE cart.user_id = ?
    """, (session["user_id"],)).fetchall()

    total = sum(item["subtotal"] for item in items)

    conn.close()

    return render_template(
        "cart.html",
        items=items,
        total=total
    )


@app.route("/update-cart/<int:cart_id>", methods=["POST"])
@login_required
def update_cart(cart_id):

    csrf_required()

    try:
        quantity = int(request.form.get("quantity", "1"))
    except ValueError:
        flash("Invalid quantity.")
        return redirect(url_for("cart_view"))

    if quantity < 1 or quantity > 20:
        flash("Quantity must be between 1 and 20.")
        return redirect(url_for("cart_view"))

    conn = get_db()

    conn.execute("""
        UPDATE cart SET quantity = ?
        WHERE id = ? AND user_id = ?
    """, (quantity, cart_id, session["user_id"]))

    conn.commit()
    conn.close()

    return redirect(url_for("cart_view"))


@app.route("/remove-cart/<int:cart_id>", methods=["POST"])
@login_required
def remove_cart(cart_id):

    csrf_required()

    conn = get_db()

    conn.execute("""
        DELETE FROM cart
        WHERE id = ? AND user_id = ?
    """, (cart_id, session["user_id"]))

    conn.commit()
    conn.close()

    flash("Item removed from cart.")
    return redirect(url_for("cart_view"))


# ---------------- CHECKOUT ----------------

@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():

    conn = get_db()

    if request.method == "POST":
        csrf_required()

        address = request.form.get("address", "").strip()
        phone = request.form.get("phone", "").strip()

        if not address or not phone:
            conn.close()
            flash("Enter delivery address and phone number.")
            return redirect(url_for("checkout"))

        if len(address) > 500 or len(phone) > 20:
            conn.close()
            flash("Please check your delivery details.")
            return redirect(url_for("checkout"))

        items = conn.execute("""
            SELECT foods.id, foods.name, foods.price,
                   foods.available, cart.quantity
            FROM cart
            JOIN foods ON cart.food_id = foods.id
            WHERE cart.user_id = ?
        """, (session["user_id"],)).fetchall()

        if not items:
            conn.close()
            flash("Your cart is empty.")
            return redirect(url_for("cart_view"))

        if any(not item["available"] for item in items):
            conn.close()
            flash("Some cart items are unavailable. Please update your cart.")
            return redirect(url_for("cart_view"))

        # Always calculate prices using the database
        total = sum(
            item["price"] * item["quantity"]
            for item in items
        )

        cursor = conn.execute("""
            INSERT INTO orders
            (user_id, address, phone, total, payment_method, status)
            VALUES (?, ?, ?, ?, 'COD', 'Pending')
        """, (
            session["user_id"], address, phone, total
        ))

        order_id = cursor.lastrowid

        for item in items:
            conn.execute("""
                INSERT INTO order_items
                (order_id, food_id, food_name, price, quantity)
                VALUES (?, ?, ?, ?, ?)
            """, (
                order_id,
                item["id"],
                item["name"],
                item["price"],
                item["quantity"]
            ))

        conn.execute(
            "DELETE FROM cart WHERE user_id = ?",
            (session["user_id"],)
        )

        conn.commit()
        conn.close()

        flash(f"Order #{order_id} placed successfully!")
        return redirect(url_for("my_orders"))

    items = conn.execute("""
        SELECT foods.name, foods.price, cart.quantity,
               (foods.price * cart.quantity) AS subtotal
        FROM cart
        JOIN foods ON cart.food_id = foods.id
        WHERE cart.user_id = ?
    """, (session["user_id"],)).fetchall()

    total = sum(item["subtotal"] for item in items)

    conn.close()

    if not items:
        flash("Your cart is empty.")
        return redirect(url_for("cart_view"))

    return render_template(
        "checkout.html",
        items=items,
        total=total
    )


# ---------------- CUSTOMER ORDERS ----------------


@app.route("/orders")
@login_required
def my_orders():

    conn = get_db()

    orders = conn.execute("""
        SELECT * FROM orders
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (session["user_id"],)).fetchall()

    order_items = {}

    for order in orders:
        items = conn.execute("""
            SELECT food_name, price, quantity,
                   (price * quantity) AS subtotal
            FROM order_items
            WHERE order_id = ?
        """, (order["id"],)).fetchall()

        order_items[order["id"]] = items

    conn.close()

    return render_template(
        "orders.html",
        orders=orders,
        order_items=order_items
    )



# ---------------- ADMIN ----------------

@app.route("/admin")
@admin_required
def admin_dashboard():

    conn = get_db()

    food_count = conn.execute(
        "SELECT COUNT(*) FROM foods"
    ).fetchone()[0]

    order_count = conn.execute(
        "SELECT COUNT(*) FROM orders"
    ).fetchone()[0]

    customer_count = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'customer'"
    ).fetchone()[0]

    latest_order_id = conn.execute(
        "SELECT COALESCE(MAX(id), 0) FROM orders"
    ).fetchone()[0]

    conn.close()

    return render_template(
        "admin/dashboard.html",
        food_count=food_count,
        order_count=order_count,
        customer_count=customer_count,
        latest_order_id=latest_order_id
    )
@app.route("/admin/new-orders")
@admin_required
def admin_new_orders():

    try:
        after_id = max(0, int(request.args.get("after", 0)))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid order ID"}), 400

    conn = get_db()

    new_orders = conn.execute("""
        SELECT orders.id, orders.total, orders.created_at,
               users.fullname
        FROM orders
        JOIN users ON orders.user_id = users.id
        WHERE orders.id > ?
        ORDER BY orders.id ASC
        LIMIT 20
    """, (after_id,)).fetchall()

    order_count = conn.execute(
        "SELECT COUNT(*) FROM orders"
    ).fetchone()[0]

    conn.close()

    return jsonify({
        "orders": [
            {
                "id": order["id"],
                "customer": order["fullname"],
                "total": order["total"],
                "created_at": order["created_at"]
            }
            for order in new_orders
        ],
        "order_count": order_count
    })
@app.route("/admin/foods")
@admin_required
def admin_foods():

    conn = get_db()
    foods = conn.execute(
        "SELECT * FROM foods ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return render_template(
        "admin/foods.html",
        foods=foods
    )


@app.route("/admin/food/add", methods=["GET", "POST"])
@admin_required
def add_food():

    if request.method == "POST":
        csrf_required()

        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        image_url = request.form.get("image_url", "").strip()

        try:
            price = float(request.form.get("price", "0"))
        except ValueError:
            flash("Enter a valid price.")
            return redirect(url_for("add_food"))

        if not name or len(name) > 100 or price <= 0 or price > 100000:
            flash("Enter a valid food name and price.")
            return redirect(url_for("add_food"))

        if image_url and not image_url.startswith(("https://", "/static/")):
            flash("Image must use HTTPS or a local static path.")
            return redirect(url_for("add_food"))

        conn = get_db()
        conn.execute("""
            INSERT INTO foods (name, description, price, image_url)
            VALUES (?, ?, ?, ?)
        """, (name, description, price, image_url))
        conn.commit()
        conn.close()

        flash("Food item added successfully.")
        return redirect(url_for("admin_foods"))

    return render_template("admin/food_form.html", food=None)


@app.route("/admin/food/edit/<int:food_id>", methods=["GET", "POST"])
@admin_required
def edit_food(food_id):

    conn = get_db()
    food = conn.execute(
        "SELECT * FROM foods WHERE id = ?",
        (food_id,)
    ).fetchone()

    if not food:
        conn.close()
        abort(404)

    if request.method == "POST":
        csrf_required()

        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        image_url = request.form.get("image_url", "").strip()

        try:
            price = float(request.form.get("price", "0"))
        except ValueError:
            conn.close()
            flash("Enter a valid price.")
            return redirect(url_for("edit_food", food_id=food_id))

        if not name or len(name) > 100 or price <= 0 or price > 100000:
            conn.close()
            flash("Invalid food details.")
            return redirect(url_for("edit_food", food_id=food_id))

        if image_url and not image_url.startswith(("https://", "/static/")):
            conn.close()
            flash("Image must use HTTPS or a local static path.")
            return redirect(url_for("edit_food", food_id=food_id))

        available = 1 if request.form.get("available") == "1" else 0

        conn.execute("""
            UPDATE foods
            SET name = ?, description = ?, price = ?,
                image_url = ?, available = ?
            WHERE id = ?
        """, (
            name, description, price,
            image_url, available, food_id
        ))

        conn.commit()
        conn.close()

        flash("Food item updated.")
        return redirect(url_for("admin_foods"))

    conn.close()

    return render_template(
        "admin/food_form.html",
        food=food
    )


@app.route("/admin/food/delete/<int:food_id>", methods=["POST"])
@admin_required
def delete_food(food_id):

    csrf_required()

    conn = get_db()

    conn.execute(
        "DELETE FROM cart WHERE food_id = ?",
        (food_id,)
    )

    conn.execute(
        "DELETE FROM foods WHERE id = ?",
        (food_id,)
    )

    conn.commit()
    conn.close()

    flash("Food item deleted.")
    return redirect(url_for("admin_foods"))



@app.route("/admin/orders")
@admin_required
def admin_orders():

    conn = get_db()

    orders = conn.execute("""
        SELECT orders.*, users.fullname, users.email
        FROM orders
        JOIN users ON orders.user_id = users.id
        ORDER BY orders.created_at DESC
    """).fetchall()

    order_items = {}

    for order in orders:
        items = conn.execute("""
            SELECT food_name, price, quantity,
                   (price * quantity) AS subtotal
            FROM order_items
            WHERE order_id = ?
        """, (order["id"],)).fetchall()

        order_items[order["id"]] = items

    conn.close()

    return render_template(
        "admin/orders.html",
        orders=orders,
        order_items=order_items,
        statuses=ORDER_STATUSES
    )


@app.route("/admin/order/update/<int:order_id>", methods=["POST"])
@admin_required
def update_order_status(order_id):

    csrf_required()

    status = request.form.get("status", "")

    if status not in ORDER_STATUSES:
        flash("Invalid order status.")
        return redirect(url_for("admin_orders"))

    conn = get_db()

    cursor = conn.execute("""
        UPDATE orders SET status = ?
        WHERE id = ?
    """, (status, order_id))

    conn.commit()
    conn.close()

    if cursor.rowcount:
        flash("Order status updated.")
    else:
        flash("Order not found.")

    return redirect(url_for("admin_orders"))


# ---------------- DASHBOARD COMPATIBILITY ----------------

@app.route("/dashboard")
@login_required
def dashboard():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("home"))


# ---------------- START APPLICATION ----------------

if __name__ == "__main__":
    create_tables()
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True
    )
