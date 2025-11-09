from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.cache import cache_page
from django_ratelimit.decorators import ratelimit
from ipware import get_client_ip
from .models import RequestLog, BlockedIP, SuspiciousIP
import logging

logger = logging.getLogger(__name__)


@ratelimit(key='ip', rate='10/m', method='GET')
@require_http_methods(["GET"])
def request_logs_view(request):
    """
    Endpoint to view request logs. Rate limited to 10 requests per minute per IP.
    """
    client_ip, _ = get_client_ip(request)
    
    try:
        logs = RequestLog.objects.all()[:100]  # Get last 100 logs
        data = {
            'count': len(logs),
            'logs': [
                {
                    'ip': log.ip_address,
                    'path': log.path,
                    'timestamp': log.timestamp.isoformat(),
                    'country': log.country,
                    'city': log.city,
                }
                for log in logs
            ]
        }
        return JsonResponse(data)
    except Exception as e:
        logger.error(f"Error fetching request logs: {e}")
        return JsonResponse({'error': 'Failed to fetch logs'}, status=500)


@ratelimit(key='ip', rate='20/h', method='GET')
@require_http_methods(["GET"])
def suspicious_ips_view(request):
    """
    Endpoint to view suspicious IPs. Rate limited to 20 requests per hour per IP.
    """
    try:
        suspicious = SuspiciousIP.objects.filter(is_blocked=False)[:50]
        data = {
            'count': len(suspicious),
            'suspicious_ips': [
                {
                    'ip': ip.ip_address,
                    'risk_level': ip.risk_level,
                    'reason': ip.reason,
                    'detected_at': ip.detected_at.isoformat(),
                    'flagged_count': ip.flagged_count,
                }
                for ip in suspicious
            ]
        }
        return JsonResponse(data)
    except Exception as e:
        logger.error(f"Error fetching suspicious IPs: {e}")
        return JsonResponse({'error': 'Failed to fetch suspicious IPs'}, status=500)


@ratelimit(key='ip', rate='5/m', method='GET')
@require_http_methods(["GET"])
def health_check(request):
    """
    Health check endpoint for monitoring. Rate limited to 5 requests per minute per IP.
    """
    return JsonResponse({'status': 'healthy', 'service': 'ip-tracking'})


@ratelimit(key='ip', rate='30/m', method='GET')
@require_http_methods(["GET"])
def ip_stats_view(request):
    """
    Endpoint to get statistics about logged IPs. Rate limited to 30 requests per minute per IP.
    """
    try:
        total_requests = RequestLog.objects.count()
        unique_ips = RequestLog.objects.values('ip_address').distinct().count()
        blocked_count = BlockedIP.objects.count()
        suspicious_count = SuspiciousIP.objects.count()
        
        data = {
            'total_requests': total_requests,
            'unique_ips': unique_ips,
            'blocked_ips': blocked_count,
            'suspicious_ips': suspicious_count,
        }
        return JsonResponse(data)
    except Exception as e:
        logger.error(f"Error fetching IP stats: {e}")
        return JsonResponse({'error': 'Failed to fetch statistics'}, status=500)
