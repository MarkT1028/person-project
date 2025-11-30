import os
from datetime import datetime, timedelta
from flask import Flask, render_template, redirect, url_for, flash, request, session, abort
from flask_wtf import CSRFProtect
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from models import db, User
from forms import RegistrationForm, LoginForm, TOTPForm
from utils import verify_password, hash_password, generate_totp_uri, verify_totp, generate_qr_image

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URI', 'sqlite:///secure_auth.db')
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'change-me-to-a-random-secret')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False  # set True in production with HTTPS
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_HTTPONLY'] = True

# Initialize extensions
db.init_app(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

limiter = Limiter(
    key_func=get_remote_address
)
limiter.init_app(app)

with app.app_context():
    db.create_all()

# In-memory demonstration stores (use Redis etc. in production)
FAILED_ATTEMPTS = {}
LOCKED_ACCOUNTS = {}
MAX_FAILED = 5
LOCKOUT_MINUTES = 15

@login_manager.user_loader
def load_user(user_id):
    try:
        return User.query.get(int(user_id))
    except Exception:
        return None

@app.cli.command('db_create')
def db_create():
    with app.app_context():
        db.create_all()
        print('Database created')

@app.route('/')
def index():
    return render_template('base.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit('5 per minute')
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower() if form.email.data else None
        password = form.password.data

        if '<' in email:
            flash('Invalid email address.', 'danger')
            return redirect(url_for('register'))

        hashed = hash_password(password)
        user = User(username=username, email=email, password_hash=hashed)
        try:
            db.session.add(user)
            db.session.commit()
            login_user(user)  # log in to allow MFA setup
            flash('Registration successful. Please complete MFA setup.', 'success')
            return redirect(url_for('mfa_setup', user_id=user.id))
        except IntegrityError:
            db.session.rollback()
            flash('Username or email already exists.', 'danger')
    return render_template('register.html', form=form)

@app.route('/mfa_setup/<int:user_id>', methods=['GET', 'POST'])
@login_required
def mfa_setup(user_id):
    # only allow the same user to setup their own MFA
    if current_user.id != user_id:
        abort(403)
    user = User.query.get(user_id)
    if not user:
        abort(404)
    if not user.totp_secret:
        user.totp_secret = User.generate_totp_secret()
        db.session.commit()
    uri = generate_totp_uri(user.email or user.username, user.totp_secret, issuer_name='SecureAuthDemo')
    qr_b64 = generate_qr_image(uri)
    form = TOTPForm()
    if form.validate_on_submit():
        token = form.token.data.strip()
        if verify_totp(user.totp_secret, token):
            user.mfa_enabled = True
            db.session.commit()
            flash('MFA setup complete.', 'success')
            return redirect(url_for('profile'))
        else:
            flash('Invalid token. Try again.', 'danger')
    return render_template('mfa_setup.html', qr_b64=qr_b64, uri=uri, form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def login():
    form = LoginForm()
    if form.validate_on_submit():
        identifier = form.username.data.strip()
        password = form.password.data
        user = User.query.filter((User.username == identifier) | (User.email == identifier)).first()
        if not user:
            flash('Invalid credentials', 'danger')
            return render_template('login.html', form=form)

        # Check lockout
        locked_until = LOCKED_ACCOUNTS.get(user.id)
        if locked_until and locked_until > datetime.utcnow():
            flash('Account locked due to multiple failed attempts. Try later.', 'danger')
            return render_template('login.html', form=form)

        # verify password
        if verify_password(password, user.password_hash):
            # reset failed attempts
            FAILED_ATTEMPTS.pop(user.id, None)
            login_user(user)
            session['mfa_passed'] = False
            if user.mfa_enabled:
                return redirect(url_for('mfa_verify'))
            session['mfa_passed'] = True
            flash('Login successful', 'success')
            return redirect(url_for('profile'))
        else:
            # increment failed attempts
            count = FAILED_ATTEMPTS.get(user.id, 0) + 1
            FAILED_ATTEMPTS[user.id] = count
            if count >= MAX_FAILED:
                LOCKED_ACCOUNTS[user.id] = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
                flash('Account locked due to multiple failed attempts.', 'danger')
            else:
                flash('Invalid credentials', 'danger')
    return render_template('login.html', form=form)

@app.route('/mfa_verify', methods=['GET', 'POST'])
@login_required
def mfa_verify():
    form = TOTPForm()
    user = current_user
    if not user.mfa_enabled:
        flash('MFA not enabled for this account.', 'warning')
        return redirect(url_for('profile'))
    if form.validate_on_submit():
        token = form.token.data.strip()
        if verify_totp(user.totp_secret, token):
            session['mfa_passed'] = True
            flash('MFA verified.', 'success')
            return redirect(url_for('profile'))
        else:
            flash('Invalid token.', 'danger')
    return render_template('mfa_verify.html', form=form)

@app.route('/profile')
@login_required
def profile():
    if current_user.mfa_enabled and not session.get('mfa_passed'):
        return redirect(url_for('mfa_verify'))
    return render_template('profile.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Logged out.', 'info')
    return redirect(url_for('index'))

# Security headers
@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; object-src 'none';"
    return response

if __name__ == '__main__':
    # For development only: ssl_context='adhoc' will create a self-signed cert
    app.run(debug=True)
