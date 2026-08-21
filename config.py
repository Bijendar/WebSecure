import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'websecure-development-secret-key-9x7v')
    
    # Check if running in Docker container
    IS_DOCKER = os.path.exists('/.dockerenv') or os.path.exists('/proc/1/cgroup') and 'docker' in open('/proc/1/cgroup').read()
    
    if IS_DOCKER:
        DATA_DIR = '/app/data'
    else:
        DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
        
    os.makedirs(DATA_DIR, exist_ok=True)
    
    DATABASE_PATH = os.path.join(DATA_DIR, 'websecure.db')
    SQLALCHEMY_DATABASE_URI = f'sqlite:///{DATABASE_PATH}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    DEFAULT_CRAWL_DEPTH = 3
    DEFAULT_TIMEOUT = 10
    DEFAULT_USER_AGENT = 'Mozilla/5.0 (compatible; WebSecureScanner/1.0; +http://websecurescanner.local)'
    
    # Excluded directories/paths by default (e.g. to prevent logout loops)
    DEFAULT_EXCLUDED_PATHS = ['logout', 'signout', 'exit', 'delete_account', 'deactivate']
