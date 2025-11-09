from django.core.cache import cache
from django.http import HttpResponseForbidden
from django.utils.deprecation import MiddlewareMixin
from ipware import get_client_ip
from .models import BlockedIP, RequestLog
import logging
import geoip2.database
from django.conf import settings
import os

logger = logging.getLogger(__name__)


class IPLoggingMiddleware(MiddlewareMixin):
    """
    Middleware that logs every incoming request's IP address,
    timestamp, path, and geolocation to the database, while blocking blacklisted IPs.
    """

    BLOCKED_IP_CACHE_PREFIX = "blocked_ip_"
    BLOCKED_IP_CACHE_TIMEOUT = 300  # seconds
    GEOLOCATION_CACHE_PREFIX = "geo_"
    GEOLOCATION_CACHE_TIMEOUT = 86400  # 24 hours
    
    _geoip_reader = None

    @classmethod
    def _get_geoip_reader(cls):
        """Lazily initialize GeoIP reader"""
        if cls._geoip_reader is None:
            try:
                # Look for GeoLite2 database
                db_path = getattr(settings, 'GEOIP_DB_PATH', None)
                if not db_path:
                    # Try to find the database in common locations
                    possible_paths = [
                        '/usr/share/GeoIP/GeoLite2-City.mmdb',
                        'C:\\GeoIP\\GeoLite2-City.mmdb',
                        os.path.join(settings.BASE_DIR, 'GeoLite2-City.mmdb'),
                    ]
                    for path in possible_paths:
                        if os.path.exists(path):
                            db_path = path
                            break
                
                if db_path and os.path.exists(db_path):
                    cls._geoip_reader = geoip2.database.Reader(db_path)
                else:
                    logger.warning("GeoLite2 database not found. Geolocation will be disabled.")
            except Exception as e:
                logger.error(f"Error initializing GeoIP reader: {e}")
        return cls._geoip_reader

    @classmethod
    def _is_blocked(cls, ip_address: str) -> bool:
        """Check if an IP address is blocked, caching the result."""
        cache_key = f"{cls.BLOCKED_IP_CACHE_PREFIX}{ip_address}"
        cached_value = cache.get(cache_key)
        if cached_value is not None:
            return cached_value

        is_blocked = BlockedIP.objects.filter(ip_address=ip_address).exists()
        cache.set(cache_key, is_blocked, cls.BLOCKED_IP_CACHE_TIMEOUT)
        return is_blocked

    @classmethod
    def _get_geolocation(cls, ip_address: str):
        """Get geolocation data for an IP, with caching."""
        # Don't attempt geolocation for private IPs
        if ip_address.startswith(('127.', '192.168.', '10.', '172.')):
            return None, None
        
        cache_key = f"{cls.GEOLOCATION_CACHE_PREFIX}{ip_address}"
        cached_geo = cache.get(cache_key)
        if cached_geo is not None:
            return cached_geo['country'], cached_geo['city']

        country = None
        city = None
        
        try:
            reader = cls._get_geoip_reader()
            if reader:
                response = reader.city(ip_address)
                country = response.country.iso_code or response.country.name
                city = response.city.name
                # Cache the result
                cache.set(cache_key, {'country': country, 'city': city}, cls.GEOLOCATION_CACHE_TIMEOUT)
        except Exception as e:
            logger.debug(f"Geolocation lookup failed for {ip_address}: {e}")
        
        return country, city

    def process_request(self, request):
        """
        Called for each request before Django determines which view to use.

        Args:
            request: The HttpRequest object

        Returns:
            HttpResponseForbidden if the IP is blocked, otherwise None.
        """
        client_ip, is_routable = get_client_ip(request)
 
        if client_ip is None:
            client_ip = "0.0.0.0"
            logger.warning("Could not determine client IP address")

        if self._is_blocked(client_ip):
            logger.info("Blocked request from IP %s", client_ip)
            return HttpResponseForbidden("Your IP has been blocked.")

        path = request.path
        
        # Get geolocation data
        country, city = self._get_geolocation(client_ip)

        try:
            RequestLog.objects.create(
                ip_address=client_ip,
                path=path,
                country=country,
                city=city
            )
        except Exception as exc:
            logger.error("Error logging request: %s", exc)

        return None