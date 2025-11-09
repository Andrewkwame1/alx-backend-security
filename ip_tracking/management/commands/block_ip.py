from django.core.management.base import BaseCommand, CommandError
from django.core.cache import cache
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    """
    Management command to add IP addresses to the blacklist.
    
    Usage:
        python manage.py block_ip 192.168.1.1 --reason "Spam bot"
        python manage.py block_ip 10.0.0.5
    """
    help = 'Block an IP address by adding it to the blacklist'

    def add_arguments(self, parser):
        """Define command line arguments"""
        parser.add_argument(
            'ip_address',
            type=str,
            help='IP address to block (IPv4 or IPv6)'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='',
            help='Reason for blocking this IP (optional)'
        )

    def handle(self, *args, **options):
        """Execute the command"""
        ip_address = options['ip_address']
        reason = options['reason']
        
        try:
            # Try to create the blocked IP entry
            blocked_ip, created = BlockedIP.objects.get_or_create(
                ip_address=ip_address,
                defaults={'reason': reason}
            )
            
            if created:
                # Clear cache for this IP
                cache_key = f"blocked_ip_{ip_address}"
                cache.set(cache_key, True, 300)
                
                self.stdout.write(
                    self.style.SUCCESS(
                        f'Successfully blocked IP: {ip_address}'
                    )
                )
                if reason:
                    self.stdout.write(f'Reason: {reason}')
            else:
                self.stdout.write(
                    self.style.WARNING(
                        f'IP {ip_address} is already blocked'
                    )
                )
                
        except Exception as e:
            raise CommandError(f'Error blocking IP: {e}')