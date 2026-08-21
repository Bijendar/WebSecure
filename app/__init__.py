from flask import Flask
from config import Config
from app.database import db_session

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    
    # Register routes blueprint
    from app.routes import main_bp
    app.register_blueprint(main_bp)
    
    # Teardown database session at the end of each request/context
    @app.teardown_appcontext
    def shutdown_session(exception=None):
        db_session.remove()
        
    return app
