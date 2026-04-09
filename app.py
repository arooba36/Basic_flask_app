import os
from dotenv import load_dotenv
load_dotenv()

from flask import Flask, render_template, redirect, url_for, request, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename
from functools import wraps

# ── App Setup ──────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'fallback-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///users.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2MB max upload

# Lab 07 Task 3: Secure Cookies
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # Prevents JS access to cookies
    SESSION_COOKIE_SAMESITE='Lax',  # Mitigates CSRF
    # SESSION_COOKIE_SECURE=True,   # Enable in production (HTTPS)
)

# ── Extensions ─────────────────────────────────────────────────────────────
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)

# Lab 08 Task 1: Security Headers (force_https=False for local dev)
Talisman(app, force_https=False, content_security_policy=None)

# Lab 08 Task 2: Rate Limiting
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

# ── Models ─────────────────────────────────────────────────────────────────
class User(db.Model, UserMixin):
    id         = db.Column(db.Integer, primary_key=True)
    username   = db.Column(db.String(20), unique=True, nullable=False)
    email      = db.Column(db.String(120), unique=True, nullable=False)
    password   = db.Column(db.String(60), nullable=False)
    is_admin   = db.Column(db.Boolean, default=False)  # Lab 08 Task 5: RBAC

    def __repr__(self):
        return f"User('{self.username}', '{self.email}')"


class Student(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(50), nullable=False)
    last_name  = db.Column(db.String(50), nullable=False)
    email      = db.Column(db.String(120), nullable=False)
    age        = db.Column(db.Integer, nullable=False)

    def __repr__(self):
        return f"Student('{self.id}', '{self.first_name}')"


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ── Lab 08 Task 5: RBAC Decorator ──────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


# ── Lab 08 Task 3: File Upload Helper ──────────────────────────────────────
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ── Routes ─────────────────────────────────────────────────────────────────
@app.route('/')
@app.route('/home')
def home():
    students = Student.query.all()
    return render_template('index.html', students=students)


@app.route('/register', methods=['GET', 'POST'])
def register():
    from forms import RegistrationForm
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    form = RegistrationForm()
    if form.validate_on_submit():
        # Lab 07 Task 5: Secure Password Storage with bcrypt
        hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user = User(username=form.username.data, email=form.email.data, password=hashed_password)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully! You can now log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")  # Lab 08 Task 2: Rate Limiting on login
def login():
    from forms import LoginForm
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    form = LoginForm()
    if form.validate_on_submit():
        # Lab 07 Task 2: Parameterized query via SQLAlchemy ORM
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            login_user(user, remember=form.remember.data)
            next_page = request.args.get('next')
            flash('Login successful!', 'success')
            return redirect(next_page) if next_page else redirect(url_for('home'))
        else:
            flash('Login failed. Check email and password.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('home'))


@app.route('/add', methods=['POST'])
@login_required
def add_student():
    from forms import StudentForm
    form = StudentForm()
    if form.validate_on_submit():
        student = Student(
            first_name=form.first_name.data,
            last_name=form.last_name.data,
            email=form.email.data,
            age=int(form.age.data)
        )
        db.session.add(student)
        db.session.commit()
        flash('Student added successfully!', 'success')
    return redirect(url_for('home'))


@app.route('/delete/<int:id>')
@login_required
def delete_student(id):
    student = Student.query.get_or_404(id)
    db.session.delete(student)
    db.session.commit()
    flash('Student deleted.', 'info')
    return redirect(url_for('home'))


@app.route('/update/<int:id>', methods=['GET', 'POST'])
@login_required
def update_student(id):
    from forms import StudentForm
    student = Student.query.get_or_404(id)
    form = StudentForm(obj=student)
    if form.validate_on_submit():
        student.first_name = form.first_name.data
        student.last_name  = form.last_name.data
        student.email      = form.email.data
        student.age        = int(form.age.data)
        db.session.commit()
        flash('Student updated!', 'success')
        return redirect(url_for('home'))
    return render_template('update.html', form=form, student=student)


# Lab 08 Task 3: Secure File Upload
@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_file():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'warning')
            return redirect(request.url)
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.', 'warning')
            return redirect(request.url)
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)  # removes path traversal
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            flash(f'File "{filename}" uploaded successfully!', 'success')
            return redirect(url_for('home'))
        else:
            flash('Invalid file type. Only PNG, JPG, JPEG, GIF allowed.', 'danger')
    return render_template('upload.html')


# Lab 08 Task 5: Admin-only route (RBAC)
@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    users = User.query.all()
    return render_template('admin.html', users=users)


@app.route('/admin/delete_user/<int:id>')
@login_required
@admin_required
def delete_user(id):
    user = User.query.get_or_404(id)
    db.session.delete(user)
    db.session.commit()
    flash('User deleted.', 'info')
    return redirect(url_for('admin_panel'))


# Lab 07 Task 4: Custom Error Handlers (no stack trace leakage)
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500


@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403


@app.errorhandler(429)
def ratelimit_handler(e):
    return render_template('429.html'), 429


# ── DB Init & Run ──────────────────────────────────────────────────────────
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)  # debug=True for development; set False in production
