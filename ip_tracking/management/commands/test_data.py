from django.core.management.base import BaseCommand
from django.utils import timezone
from ip_tracking.models import RequestLog, BlockedIP, SuspiciousIP
from datetime import timedelta
import random


class Command(BaseCommand):
    help = 'Test the IP tracking system by generating sample data'

    def add_arguments(self, parser):
        parser.add_argument(
            '--count',
            type=int,
            default=50,
            help='Number of test request logs to generate'
        )
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Clear all existing logs before generating test data'
        )

    def handle(self, *args, **options):
        count = options['count']
        
        if options['clear']:
            RequestLog.objects.all().delete()
            BlockedIP.objects.all().delete()
            SuspiciousIP.objects.all().delete()
            self.stdout.write(self.style.SUCCESS('Cleared all existing data'))

        # Test IPs
        test_ips = [
            '192.168.1.100',
            '10.0.0.50',
            '203.0.113.45',
            '198.51.100.0',
            '192.0.2.10',
        ]

        # Countries and cities
        locations = [
            ('US', 'New York'),
            ('US', 'San Francisco'),
            ('GB', 'London'),
            ('DE', 'Berlin'),
            ('JP', 'Tokyo'),
        ]

        paths = [
            '/',
            '/admin/',
            '/login/',
            '/api/users/',
            '/api/posts/',
            '/about/',
            '/settings/',
            '/api/auth/',
        ]

        self.stdout.write(f'Generating {count} test request logs...')
        
        for i in range(count):
            ip = random.choice(test_ips)
            country, city = random.choice(locations)
            path = random.choice(paths)
            
            # Backdate some logs to simulate historical data
            hours_ago = random.randint(0, 48)
            timestamp = timezone.now() - timedelta(hours=hours_ago)
            
            RequestLog.objects.create(
                ip_address=ip,
                path=path,
                country=country,
                city=city,
                timestamp=timestamp
            )

        self.stdout.write(self.style.SUCCESS(f'✓ Generated {count} request logs'))

        # Create some blocked IPs
        self.stdout.write('Creating test blocked IPs...')
        blocked_ips = ['192.168.1.200', '10.0.0.100', '203.0.113.200']
        
        for ip in blocked_ips:
            BlockedIP.objects.get_or_create(
                ip_address=ip,
                defaults={'reason': 'Test blocked IP'}
            )

        self.stdout.write(self.style.SUCCESS(f'✓ Created {len(blocked_ips)} blocked IPs'))

        # Create some suspicious IPs
        self.stdout.write('Creating test suspicious IPs...')
        suspicious_ips = [
            {
                'ip_address': '198.51.100.100',
                'risk_level': 'high',
                'reason': 'Excessive requests detected',
            },
            {
                'ip_address': '192.0.2.50',
                'risk_level': 'medium',
                'reason': 'Multiple sensitive path accesses',
            },
        ]
        
        for ip_data in suspicious_ips:
            SuspiciousIP.objects.get_or_create(
                ip_address=ip_data['ip_address'],
                defaults={
                    'risk_level': ip_data['risk_level'],
                    'reason': ip_data['reason'],
                }
            )

        self.stdout.write(self.style.SUCCESS(f'✓ Created {len(suspicious_ips)} suspicious IPs'))

        # Display statistics
        self.stdout.write(self.style.SUCCESS('\n=== IP Tracking Statistics ==='))
        self.stdout.write(f'Total request logs: {RequestLog.objects.count()}')
        self.stdout.write(f'Unique IPs: {RequestLog.objects.values("ip_address").distinct().count()}')
        self.stdout.write(f'Blocked IPs: {BlockedIP.objects.count()}')
        self.stdout.write(f'Suspicious IPs: {SuspiciousIP.objects.count()}')
        self.stdout.write(f'  - Critical: {SuspiciousIP.objects.filter(risk_level="critical").count()}')
        self.stdout.write(f'  - High: {SuspiciousIP.objects.filter(risk_level="high").count()}')
        self.stdout.write(f'  - Medium: {SuspiciousIP.objects.filter(risk_level="medium").count()}')
        self.stdout.write(f'  - Low: {SuspiciousIP.objects.filter(risk_level="low").count()}')
