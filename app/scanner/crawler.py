import urllib.parse
from bs4 import BeautifulSoup
from collections import deque
from app.scanner.utils import make_request
import logging

logger = logging.getLogger("WebSecureCrawler")

def canonicalize_url(url, base_url):
    """Normalize and resolve relative URLs to absolute canonical form"""
    # Resolve relative URL
    resolved = urllib.parse.urljoin(base_url, url)
    # Parse URL
    parsed = urllib.parse.urlparse(resolved)
    # Normalize path (remove double slashes, resolve references)
    path = parsed.path
    # Clear out fragment/anchor references
    canonical = urllib.parse.urlunparse((
        parsed.scheme,
        parsed.netloc.lower(),
        path,
        parsed.params,
        parsed.query,
        ''  # No fragment
    ))
    return canonical

def is_same_domain(url1, url2):
    """Check if two URLs share the same domain"""
    try:
        return urllib.parse.urlparse(url1).netloc.lower() == urllib.parse.urlparse(url2).netloc.lower()
    except Exception:
        return False

def parse_forms(html_content, page_url):
    """Extract form structures from page HTML"""
    forms = []
    try:
        soup = BeautifulSoup(html_content, 'html.parser')
        for form_tag in soup.find_all('form'):
            action = form_tag.get('action', '')
            method = form_tag.get('method', 'GET').upper()
            action_url = canonicalize_url(action, page_url)
            
            inputs = []
            for input_tag in form_tag.find_all(['input', 'textarea', 'select']):
                inp_name = input_tag.get('name')
                inp_type = input_tag.get('type', 'text').lower() if input_tag.name == 'input' else input_tag.name
                inp_val = input_tag.get('value', '')
                
                if inp_name:
                    inputs.append({
                        'name': inp_name,
                        'type': inp_type,
                        'value': inp_val
                    })
                    
            forms.append({
                'form_action': action_url,
                'method': method,
                'inputs': inputs
            })
    except Exception as e:
        logger.error(f"Error parsing forms on page {page_url}: {e}")
    return forms

def crawl_site(session, seed_url, max_depth=3, timeout=10, excluded_paths=None):
    """Breadth-first crawl of target site. Returns list of crawled URLs and form lists"""
    if excluded_paths is None:
        excluded_paths = []
        
    crawled_details = {}  # URL string -> { 'depth': x, 'status_code': x, 'forms': [...] }
    forms_list = []
    
    # Queue stores (url, current_depth)
    queue = deque([(canonicalize_url(seed_url, seed_url), 0)])
    visited = set()
    
    logger.info(f"Starting crawl from: {seed_url} (max_depth={max_depth})")
    
    while queue:
        current_url, depth = queue.popleft()
        
        if current_url in visited:
            continue
            
        visited.add(current_url)
        
        # Check exclusion rules
        is_excluded = False
        for ex in excluded_paths:
            if ex in current_url:
                logger.info(f"Skipping excluded path: {current_url} (matched '{ex}')")
                is_excluded = True
                break
        if is_excluded:
            continue
            
        logger.info(f"Crawling URL: {current_url} at depth {depth}")
        response = make_request(session, current_url, method='GET', timeout=timeout)
        
        if response is None:
            crawled_details[current_url] = {
                'depth': depth,
                'status_code': 0,
                'forms_count': 0
            }
            continue
            
        status_code = response.status_code
        content_type = response.headers.get('Content-Type', '')
        
        # We only crawl HTML pages
        html_content = ""
        if 'text/html' in content_type:
            html_content = response.text
            
        # Parse forms on current page
        page_forms = parse_forms(html_content, current_url)
        forms_list.extend(page_forms)
        
        crawled_details[current_url] = {
            'depth': depth,
            'status_code': status_code,
            'forms_count': len(page_forms)
        }
        
        # If max depth is reached, do not enqueue children links
        if depth >= max_depth:
            continue
            
        if html_content:
            try:
                soup = BeautifulSoup(html_content, 'html.parser')
                for anchor in soup.find_all('a'):
                    href = anchor.get('href')
                    if not href:
                        continue
                        
                    child_url = canonicalize_url(href, current_url)
                    
                    # Ensure child is within same domain and not already visited/queued
                    if is_same_domain(seed_url, child_url) and child_url not in visited:
                        # Prevent duplicate enqueuing
                        if child_url not in [item[0] for item in queue]:
                            queue.append((child_url, depth + 1))
            except Exception as e:
                logger.error(f"Error parsing anchors on {current_url}: {e}")
                
    return crawled_details, forms_list
