from flask import Flask
from flask_sqlalchemy import SQLAlchemy
import config
import os

# Initialize extensions
db = SQLAlchemy()

def create_app():
    """Application factory function to create and configure the Flask app."""
    app = Flask(__name__)
    
    # Configure the app
    app.config['SQLALCHEMY_DATABASE_URI'] = config.SQLALCHEMY_DATABASE_URI
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = config.SQLALCHEMY_TRACK_MODIFICATIONS
    app.config['SECRET_KEY'] = config.SECRET_KEY
    
    # Initialize extensions
    db.init_app(app)
    
    # Create necessary directories
    os.makedirs(os.path.join(config.BASE_DIR, 'logs'), exist_ok=True)
    os.makedirs(os.path.join(config.BASE_DIR, 'alerts'), exist_ok=True)
    os.makedirs(os.path.join(config.BASE_DIR, 'database'), exist_ok=True)
    
    # Register blueprints
    from routes import main as main_blueprint
    app.register_blueprint(main_blueprint)
    
    # Import models to ensure they are registered with SQLAlchemy
    import models
    
    # Create database tables
    with app.app_context():
        db.create_all()
    
    return app
