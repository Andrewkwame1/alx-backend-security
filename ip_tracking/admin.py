from django.contrib import admin
from .models import RequestLog, BlockedIP, SuspiciousIP


@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'path', 'country', 'city', 'timestamp']
    list_filter = ['timestamp', 'country', 'city']
    search_fields = ['ip_address', 'path']
    readonly_fields = ['timestamp']
    ordering = ['-timestamp']
    
    def has_add_permission(self, request):
        return False  # Prevent manual addition


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'created_at']
    list_filter = ['created_at']
    search_fields = ['ip_address', 'reason']
    readonly_fields = ['created_at']
    ordering = ['-created_at']


@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'risk_level', 'flagged_count', 'is_blocked', 'detected_at']
    list_filter = ['risk_level', 'is_blocked', 'detected_at']
    search_fields = ['ip_address', 'reason']
    readonly_fields = ['detected_at', 'flagged_count']
    fieldsets = (
        ('IP Information', {
            'fields': ('ip_address', 'risk_level', 'is_blocked')
        }),
        ('Detection Details', {
            'fields': ('reason', 'flagged_count', 'detected_at')
        }),
    )
    ordering = ['-detected_at']
    
    actions = ['mark_as_blocked', 'mark_as_unblocked']
    
    def mark_as_blocked(self, request, queryset):
        count = queryset.update(is_blocked=True)
        self.message_user(request, f'{count} IPs marked as blocked.')
    mark_as_blocked.short_description = "Mark selected IPs as blocked"
    
    def mark_as_unblocked(self, request, queryset):
        count = queryset.update(is_blocked=False)
        self.message_user(request, f'{count} IPs marked as unblocked.')
    mark_as_unblocked.short_description = "Mark selected IPs as unblocked"
