from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from flask_cors import CORS # Import CORS

app = Flask(__name__)
CORS(app) # Enable CORS for all routes
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    role = db.Column(db.String(20), default='employee') # employee, manager, admin
    pto_requests = db.relationship('PtoRequest', backref='requester', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'

class PtoRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    reason = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default='pending') # pending, approved, rejected
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    approver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True) # Manager or Admin who approved/rejected

    def __repr__(self):
        return f'<PtoRequest {self.id}>'

# Decorator for protected routes
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'message': 'Authorization token missing or invalid'}), 401
        
        token = auth_header.split(' ')[1]
        # In a real app, you'd decode and validate the JWT here.
        # For now, let's assume the token is the username for simplicity.
        user = User.query.filter_by(username=token).first()
        
        if not user:
            return jsonify({'message': 'Invalid token'}), 401
        
        request.current_user = user # Attach user to request context
        return f(*args, **kwargs)
    return decorated_function


@app.route('/')
def home():
    return "PTO App Backend"

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    role = data.get('role', 'employee') # Default role is employee

    if not username or not email or not password:
        return jsonify({'message': 'Missing username, email, or password'}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'message': 'Username already exists'}), 409

    if User.query.filter_by(email=email).first():
        return jsonify({'message': 'Email already exists'}), 409

    new_user = User(username=username, email=email, role=role)
    new_user.set_password(password)

    db.session.add(new_user)
    db.session.commit()

    return jsonify({'message': 'User registered successfully'}), 201

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username_or_email = data.get('username_or_email')
    password = data.get('password')

    if not username_or_email or not password:
        return jsonify({'message': 'Missing username/email or password'}), 400

    # Try to find user by username
    user = User.query.filter_by(username=username_or_email).first()
    
    # If not found by username, try by email
    if not user:
        user = User.query.filter_by(email=username_or_email).first()

    if not user or not user.check_password(password):
        return jsonify({'message': 'Invalid credentials'}), 401
    
    # In a real app, you'd generate and return a JWT here
    return jsonify({'message': 'Logged in successfully', 'token': user.username, 'role': user.role}), 200

@app.route('/pto_requests', methods=['POST'])
@login_required
def submit_pto_request():
    data = request.get_json()
    user_id = request.current_user.id # Get user ID from the authenticated user
    start_date_str = data.get('start_date')
    end_date_str = data.get('end_date')
    reason = data.get('reason')

    if not start_date_str or not end_date_str or not reason:
        return jsonify({'message': 'Missing start_date, end_date, or reason'}), 400

    try:
        start_date = datetime.strptime(start_date_str, '%Y-%m-%d').date()
        end_date = datetime.strptime(end_date_str, '%Y-%m-%d').date()
    except ValueError:
        return jsonify({'message': 'Invalid date format. Use YYYY-MM-DD'}), 400

    if start_date > end_date:
        return jsonify({'message': 'End date cannot be before start date'}), 400

    new_pto_request = PtoRequest(
        user_id=user_id,
        start_date=start_date,
        end_date=end_date,
        reason=reason,
        status='pending'
    )

    db.session.add(new_pto_request)
    db.session.commit()

    return jsonify({'message': 'PTO request submitted successfully', 'id': new_pto_request.id}), 201

@app.route('/pto_requests', methods=['GET'])
@login_required
def get_pto_requests():
    if request.current_user.role not in ['manager', 'admin']:
        return jsonify({'message': 'Unauthorized'}), 403

    requests = PtoRequest.query.all()
    output = []
    for req in requests:
        user = User.query.get(req.user_id)
        approver = User.query.get(req.approver_id) if req.approver_id else None
        output.append({
            'id': req.id,
            'username': user.username if user else 'N/A',
            'email': user.email if user else 'N/A',
            'start_date': req.start_date.strftime('%Y-%m-%d'),
            'end_date': req.end_date.strftime('%Y-%m-%d'),
            'reason': req.reason,
            'status': req.status,
            'created_at': req.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            'approver': approver.username if approver else 'N/A'
        })
    return jsonify(output), 200

@app.route('/my_pto_requests', methods=['GET'])
@login_required
def get_my_pto_requests():
    requests = PtoRequest.query.filter_by(user_id=request.current_user.id).all()
    output = []
    for req in requests:
        approver = User.query.get(req.approver_id) if req.approver_id else None
        output.append({
            'id': req.id,
            'start_date': req.start_date.strftime('%Y-%m-%d'),
            'end_date': req.end_date.strftime('%Y-%m-%d'),
            'reason': req.reason,
            'status': req.status,
            'created_at': req.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            'approver': approver.username if approver else 'N/A'
        })
    return jsonify(output), 200

@app.route('/pto_requests/<int:request_id>', methods=['PUT'])
@login_required
def update_pto_request_status(request_id):
    if request.current_user.role not in ['manager', 'admin']:
        return jsonify({'message': 'Unauthorized'}), 403

    pto_request = PtoRequest.query.get(request_id)
    if not pto_request:
        return jsonify({'message': 'PTO request not found'}), 404

    data = request.get_json()
    new_status = data.get('status')

    if new_status not in ['approved', 'rejected']:
        return jsonify({'message': 'Invalid status'}), 400

    pto_request.status = new_status
    pto_request.approver_id = request.current_user.id
    db.session.commit()

    return jsonify({'message': f'PTO request {request_id} {new_status}'}), 200


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
