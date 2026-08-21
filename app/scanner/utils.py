import requests
from config import Config
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("WebSecureHTTP")

def get_scanner_session():
    """Create a requests Session pre-configured with defaults"""
    session = requests.Session()
    session.headers.update({
        'User-Agent': Config.DEFAULT_USER_AGENT,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
    })
    return session

def make_request(session, url, method='GET', params=None, data=None, headers=None, timeout=10, allow_redirects=True):
    """Safely execute an HTTP request with logging and exception safety"""
    try:
        req_headers = headers if headers else {}
        if method.upper() == 'GET':
            response = session.get(
                url, 
                params=params, 
                headers=req_headers, 
                timeout=timeout, 
                allow_redirects=allow_redirects
            )
        elif method.upper() == 'POST':
            response = session.post(
                url, 
                params=params, 
                data=data, 
                headers=req_headers, 
                timeout=timeout, 
                allow_redirects=allow_redirects
            )
        else:
            response = session.request(
                method, 
                url, 
                params=params, 
                data=data, 
                headers=req_headers, 
                timeout=timeout, 
                allow_redirects=allow_redirects
            )
        return response
    except requests.exceptions.Timeout:
        logger.warning(f"Request timeout for URL: {url}")
    except requests.exceptions.RequestException as e:
        logger.error(f"HTTP request error for URL {url}: {e}")
    return None
