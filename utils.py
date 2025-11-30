import bcrypt
import pyotp
import qrcode
import base64
import io

BCRYPT_ROUNDS = 12

def hash_password(plain: str) -> str:
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(plain.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode('utf-8'), hashed.encode('utf-8'))
    except Exception:
        return False

def generate_totp_uri(account_name: str, secret: str, issuer_name='SecureAuth') -> str:
    # provisioning_uri generates the otpauth:// URI for authenticator apps
    return pyotp.totp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=issuer_name)

def verify_totp(secret: str, token: str) -> bool:
    totp = pyotp.TOTP(secret)
    # allow one-step window for clock skew
    return totp.verify(token, valid_window=1)

def generate_qr_image(uri: str) -> str:
    # return a data URI (base64 PNG) suitable for <img src="...">
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    b64 = base64.b64encode(buffered.getvalue()).decode('ascii')
    print(b64)
    return f"data:image/png;base64,{b64}"
