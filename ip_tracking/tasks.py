from celery import shared_task
from celery.schedules import crontab
from django.utils import timezone
from django.db.models import Count, Q
from datetime import timedelta
from .models import RequestLog, SuspiciousIP, BlockedIP
import logging

logger = logging.getLogger(__name__)

# Anomaly detection thresholds
REQUESTS_PER_HOUR_THRESHOLD = 100
SENSITIVE_PATHS = ['/admin', '/login', '/api/auth', '/api/users', '/settings']


@shared_task(bind=True)
def detect_suspicious_ips():
    """
    Hourly Celery task to detect and flag suspicious IPs based on request patterns.
    
    Flags IPs that:
    1. Exceed 100 requests per hour
    2. Access sensitive paths multiple times
    3. Show rapid geographic location changes
    """
    logger.info("Starting suspicious IP detection task...")
    
    try:
        # Get the time range for analysis (last hour)
        one_hour_ago = timezone.now() - timedelta(hours=1)
        
        # Find IPs with excessive requests
        suspicious_ips = find_ips_with_excessive_requests(one_hour_ago)
        
        # Find IPs accessing sensitive paths
        sensitive_path_ips = find_ips_accessing_sensitive_paths(one_hour_ago)
        
        # Combine and process suspicious IPs
        all_suspicious = set(suspicious_ips) | set(sensitive_path_ips)
        
        for ip_address in all_suspicious:
            process_suspicious_ip(ip_address, one_hour_ago)
        
        logger.info(f"Suspicious IP detection completed. Flagged {len(all_suspicious)} IPs.")
        return {'status': 'success', 'flagged_count': len(all_suspicious)}
        
    except Exception as e:
        logger.error(f"Error during suspicious IP detection: {e}", exc_info=True)
        return {'status': 'error', 'message': str(e)}


def find_ips_with_excessive_requests(since_time):
    """
    Find IPs that have made more than REQUESTS_PER_HOUR_THRESHOLD requests in the last hour.
    """
    excessive_ips = (
        RequestLog.objects
        .filter(timestamp__gte=since_time)
        .values('ip_address')
        .annotate(request_count=Count('id'))
        .filter(request_count__gt=REQUESTS_PER_HOUR_THRESHOLD)
        .values_list('ip_address', flat=True)
    )
    
    logger.debug(f"Found {len(excessive_ips)} IPs with excessive requests")
    return list(excessive_ips)


def find_ips_accessing_sensitive_paths(since_time):
    """
    Find IPs accessing sensitive paths multiple times in the last hour.
    """
    sensitive_path_query = Q()
    for path in SENSITIVE_PATHS:
        sensitive_path_query |= Q(path__startswith=path)
    
    suspicious_sensitive_ips = (
        RequestLog.objects
        .filter(timestamp__gte=since_time)
        .filter(sensitive_path_query)
        .values('ip_address')
        .annotate(access_count=Count('id'))
        .filter(access_count__gte=5)  # 5+ accesses to sensitive paths
        .values_list('ip_address', flat=True)
    )
    
    logger.debug(f"Found {len(suspicious_sensitive_ips)} IPs accessing sensitive paths")
    return list(suspicious_sensitive_ips)


def process_suspicious_ip(ip_address, since_time):
    """
    Process a suspicious IP: update or create SuspiciousIP record and determine risk level.
    """
    try:
        # Get request statistics for this IP
        request_count = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=since_time
        ).count()
        
        # Get sensitive path access count
        sensitive_path_query = Q()
        for path in SENSITIVE_PATHS:
            sensitive_path_query |= Q(path__startswith=path)
        
        sensitive_accesses = RequestLog.objects.filter(
            ip_address=ip_address,
            timestamp__gte=since_time
        ).filter(sensitive_path_query).count()
        
        # Determine risk level
        risk_level = determine_risk_level(request_count, sensitive_accesses)
        
        # Build reason string
        reasons = []
        if request_count > REQUESTS_PER_HOUR_THRESHOLD:
            reasons.append(f"{request_count} requests in 1 hour (threshold: {REQUESTS_PER_HOUR_THRESHOLD})")
        if sensitive_accesses >= 5:
            reasons.append(f"{sensitive_accesses} attempts to access sensitive paths")
        
        reason = "; ".join(reasons) if reasons else "Flagged during hourly check"
        
        # Update or create SuspiciousIP record
        suspicious_ip, created = SuspiciousIP.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                'risk_level': risk_level,
                'reason': reason,
                'flagged_count': SuspiciousIP.objects.filter(ip_address=ip_address).count() + 1
            }
        )
        
        # Auto-block if critical risk
        if risk_level == 'critical' and not suspicious_ip.is_blocked:
            auto_block_suspicious_ip(suspicious_ip)
        
        logger.info(
            f"Processed suspicious IP {ip_address} - "
            f"Risk: {risk_level}, Requests: {request_count}, "
            f"Sensitive accesses: {sensitive_accesses}"
        )
        
    except Exception as e:
        logger.error(f"Error processing suspicious IP {ip_address}: {e}", exc_info=True)


def determine_risk_level(request_count, sensitive_accesses):
    """
    Determine risk level based on request patterns.
    Returns: 'low', 'medium', 'high', or 'critical'
    """
    if request_count > 500 or sensitive_accesses > 20:
        return 'critical'
    elif request_count > 250 or sensitive_accesses > 10:
        return 'high'
    elif request_count > 150 or sensitive_accesses >= 5:
        return 'medium'
    else:
        return 'low'


def auto_block_suspicious_ip(suspicious_ip):
    """
    Automatically block an IP marked as critical risk.
    """
    try:
        blocked_ip, created = BlockedIP.objects.get_or_create(
            ip_address=suspicious_ip.ip_address,
            defaults={
                'reason': f'Auto-blocked: {suspicious_ip.reason}'
            }
        )
        
        suspicious_ip.is_blocked = True
        suspicious_ip.save()
        
        logger.warning(f"Auto-blocked critical risk IP: {suspicious_ip.ip_address}")
        
    except Exception as e:
        logger.error(f"Error auto-blocking IP {suspicious_ip.ip_address}: {e}", exc_info=True)


@shared_task(bind=True)
def cleanup_old_logs(days=30):
    """
    Remove RequestLog entries older than specified days (default: 30 days).
    Useful for maintaining database size and compliance with data retention policies.
    """
    try:
        cutoff_time = timezone.now() - timedelta(days=days)
        deleted_count, _ = RequestLog.objects.filter(timestamp__lt=cutoff_time).delete()
        logger.info(f"Deleted {deleted_count} request logs older than {days} days")
        return {'status': 'success', 'deleted_count': deleted_count}
    except Exception as e:
        logger.error(f"Error cleaning up old logs: {e}", exc_info=True)
        return {'status': 'error', 'message': str(e)}


@shared_task(bind=True)
def cleanup_old_suspicious_records(days=90):
    """
    Remove SuspiciousIP records that are marked as blocked and older than specified days.
    """
    try:
        cutoff_time = timezone.now() - timedelta(days=days)
        deleted_count, _ = SuspiciousIP.objects.filter(
            detected_at__lt=cutoff_time,
            is_blocked=True
        ).delete()
        logger.info(f"Deleted {deleted_count} suspicious IP records older than {days} days")
        return {'status': 'success', 'deleted_count': deleted_count}
    except Exception as e:
        logger.error(f"Error cleaning up old suspicious records: {e}", exc_info=True)
        return {'status': 'error', 'message': str(e)}


@shared_task(bind=True)
def analyze_geographic_anomalies():
    """
    Detect rapid geographic location changes (impossible travel detection).
    If an IP accesses the system from two different countries within a short timeframe,
    flag it as suspicious.
    """
    try:
        one_hour_ago = timezone.now() - timedelta(hours=1)
        
        # Get IPs with multiple countries in the last hour
        ips_with_multiple_countries = (
            RequestLog.objects
            .filter(timestamp__gte=one_hour_ago)
            .values('ip_address')
            .annotate(
                country_count=Count('country', distinct=True)
            )
            .filter(country_count__gt=1)
        )
        
        suspicious_count = 0
        for ip_record in ips_with_multiple_countries:
            ip_address = ip_record['ip_address']
            
            # Get the countries this IP accessed from
            countries = (
                RequestLog.objects
                .filter(ip_address=ip_address, timestamp__gte=one_hour_ago)
                .values_list('country', flat=True)
                .distinct()
            )
            
            countries_list = [c for c in countries if c]
            
            if len(countries_list) > 1:
                reason = f"Accessed from multiple countries: {', '.join(countries_list)}"
                
                suspicious_ip, created = SuspiciousIP.objects.update_or_create(
                    ip_address=ip_address,
                    defaults={
                        'risk_level': 'high',
                        'reason': reason,
                        'flagged_count': SuspiciousIP.objects.filter(ip_address=ip_address).count() + 1
                    }
                )
                suspicious_count += 1
                logger.warning(f"Detected geographic anomaly: {reason}")
        
        return {'status': 'success', 'anomalies_detected': suspicious_count}
        
    except Exception as e:
        logger.error(f"Error during geographic anomaly analysis: {e}", exc_info=True)
        return {'status': 'error', 'message': str(e)}
