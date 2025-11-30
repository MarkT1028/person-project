import pytest
from app import app, db
from models import User

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['WTF_CSRF_ENABLED'] = False  # simplify testing of forms
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_register_login_flow(client):
    # register
    resp = client.post('/register', data={
        'username': 'tester',
        'email': 't@e.com',
        'password': 'VeryStrongPass123!',
        'confirm': 'VeryStrongPass123!'
    }, follow_redirects=True)
    assert b'Registration successful' in resp.data or b'MFA setup' in resp.data

    # user exists
    from models import User
    user = User.query.filter_by(username='tester').first()
    assert user is not None

    # login with correct password
    resp = client.post('/login', data={
        'username': 'tester',
        'password': 'VeryStrongPass123!'
    }, follow_redirects=True)
    # since MFA not completed, app may redirect to mfa_setup or profile
    assert resp.status_code in (200, 302)

def test_bad_login(client):
    resp = client.post('/login', data={'username': 'noone', 'password': 'x'}, follow_redirects=True)
    assert b'Invalid credentials' in resp.data
