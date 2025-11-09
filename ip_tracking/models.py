from django.db import models
from django.utils import timezone
from datetime import timedelta


class RequestLog(models.Model):
    """Model to log incoming requests with geolocation data"""
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(auto_now_add=True)
    path = models.CharField(max_length=255)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)

    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"

    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address', '-timestamp']),
            models.Index(fields=['-timestamp']),
        ]


class BlockedIP(models.Model):
    """Model to store blocked IP addresses"""
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.ip_address

    class Meta:
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"


class SuspiciousIP(models.Model):
    """Model to flag suspicious IP addresses detected by anomaly detection"""
    RISK_LEVELS = [
        ('low', 'Low Risk'),
        ('medium', 'Medium Risk'),
        ('high', 'High Risk'),
        ('critical', 'Critical Risk'),
    ]
    
    ip_address = models.GenericIPAddressField(unique=True)
    risk_level = models.CharField(max_length=20, choices=RISK_LEVELS, default='medium')
    reason = models.TextField()
    detected_at = models.DateTimeField(auto_now_add=True)
    is_blocked = models.BooleanField(default=False)
    flagged_count = models.IntegerField(default=1)

    def __str__(self):
        return f"{self.ip_address} - {self.get_risk_level_display()}"

    class Meta:
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"
        ordering = ['-detected_at']

    @classmethod
    def should_auto_block(cls, ip_address: str, risk_level: str) -> bool:
        """Determine if an IP should be auto-blocked based on risk level"""
        return risk_level == 'critical'