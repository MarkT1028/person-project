from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
import pyotp

db = SQLAlchemy()

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)
    password_hash = db.Column(db.String(128), nullable=False)
    mfa_enabled = db.Column(db.Boolean, default=False)
    totp_secret = db.Column(db.String(32), nullable=True)
    created_at = db.Column(db.DateTime, server_default=db.func.now())

    @staticmethod
    def generate_totp_secret():
        # pyotp.random_base32() produces a suitable Base32 secret
        return pyotp.random_base32()

    def get_id(self):
        return str(self.id)
