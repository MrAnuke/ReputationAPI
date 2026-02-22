"""
Application Configuration
"""
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application Settings"""
    
    # Project Name
    PROJECT_NAME: str = "IP Risk / Reputation API"
    VERSION: str = "1.0.0"
    
    # Database
    DATABASE_URL: str = "sqlite:///./ip_reputation.db"
    
    # Admin credentials (set via .env)
    ADMIN_USERNAME: str
    ADMIN_PASSWORD: str
    
    # OSINT API endpoints (free, without keys or with placeholders)
    IP_API_URL: str = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    IPAPI_CO_URL: str = "https://ipapi.co/{ip}/json/"
    IPWHOIS_URL: str = "https://ipwho.is/{ip}"
    FREEIPAPI_URL: str = "https://freeipapi.com/api/json/{ip}"
    
    # DNSBL lists
    SPAMHAUS_DNSBL: str = "zen.spamhaus.org"
    SPAMCOP_DNSBL: str = "bl.spamcop.net"
    DRONEBL_DNSBL: str = "dnsbl.dronebl.org"
    SORBS_DNSBL: str = "dnsbl.sorbs.net"
    BLOCKLIST_DE_DNSBL: str = "bl.blocklist.de"
    BARRACUDA_DNSBL: str = "b.barracudacentral.org"
    FEODO_DNSBL: str = "feodotracker.abuse.ch"
    SSLBL_DNSBL: str = "sslbl.abuse.ch"
    GREENSNOW_DNSBL: str = "bl.greensnow.co"
    STOPFORUMSPAM_DNSBL: str = "bl.stopforumspam.org"
    
    # Caching settings (in seconds)
    CACHE_TTL: int = 3600  # 1 hour
    CACHE_MAX_SIZE: int = 1000
    
    # Emergency mode (global switch)
    EMERGENCY_MODE: bool = False
    
    class Config:
        env_file = ".env"
        case_sensitive = True


import os
import sys

def interactive_setup():
    """Interactive setup when .env is missing"""
    env_path = ".env"
    if not os.path.exists(env_path):
        # Force enable ANSI colors on Windows
        if sys.platform == 'win32':
            os.system('') 

        # Colors
        MAGENTA = "\033[35m"
        CYAN    = "\033[36m"
        YELLOW  = "\033[33m"
        GREEN   = "\033[32m"
        BOLD    = "\033[1m"
        RESET   = "\033[0m"

        print(f"\n{MAGENTA}{BOLD}┌──────────────────────────────────────────────────┐{RESET}")
        print(f"{MAGENTA}{BOLD}│{RESET}{CYAN}{BOLD}       Hello, welcome to Reputation API!        {RESET}{MAGENTA}{BOLD}│{RESET}")
        print(f"{MAGENTA}{BOLD}└──────────────────────────────────────────────────┘{RESET}")
        print(f"{YELLOW}   It looks like this is your first launch.{RESET}")
        print(f"{YELLOW}   Let's set up your admin credentials.{RESET}")
        print(f"{MAGENTA}────────────────────────────────────────────────────{RESET}\n")

        username = input(f"{BOLD}{CYAN} >> Create admin username:{RESET} ").strip()
        while not username:
            username = input(f"{BOLD}{CYAN} >> Username cannot be empty. Enter username:{RESET} ").strip()

        # Try to hide password input if terminal allows
        import getpass
        try:
            password = getpass.getpass(f"{BOLD}{CYAN} >> Create admin password:{RESET} ")
            if not password: # Fallback if empty
                password = input(f"{BOLD}{YELLOW} >> Password hidden but empty. Type it again:{RESET} ")
        except Exception:
            password = input(f"{BOLD}{CYAN} >> Create admin password:{RESET} ")

        with open(env_path, "w", encoding="utf-8") as f:
            f.write(f"ADMIN_USERNAME={username}\n")
            f.write(f"ADMIN_PASSWORD={password}\n")
            f.write("# Project Configuration\n")
            f.write("PROJECT_NAME=IP Risk / Reputation API\n")
            f.write("DATABASE_URL=sqlite:///./ip_reputation.db\n")

        print(f"\n{GREEN}{BOLD} [✓] Setup successful!{RESET}")
        print(f"{GREEN} [✓] Credentials saved to .env{RESET}")
        print(f"{MAGENTA}────────────────────────────────────────────────────\n{RESET}")

# Run setup before loading settings
interactive_setup()

settings = Settings()

