"""Flask extensions instantiation.

Extensions are created here without binding to an app instance.
They are initialized in the app factory via init_app().
"""

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
migrate = Migrate()
login_manager = LoginManager()
limiter = Limiter(key_func=get_remote_address)
bcrypt = Bcrypt()
csrf = CSRFProtect()

# Configure login manager defaults
login_manager.login_view = "auth.login"
login_manager.login_message_category = "warning"
