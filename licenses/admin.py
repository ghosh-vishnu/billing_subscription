from django.contrib import admin, messages
from django.utils import timezone
from django.utils.translation import ngettext
from .models import Client, License, VerificationLog, Plan, SubscriptionAuditLog, RevokedToken


@admin.register(Client)
class ClientAdmin(admin.ModelAdmin):
    list_display = ('name', 'email', 'domain', 'is_active', 'created_at')
    list_filter = ('is_active', 'created_at', 'updated_at')
    search_fields = ('name', 'email', 'domain')
    readonly_fields = ('id', 'created_at', 'updated_at')

    fieldsets = (
        ('Basic Information', {
            'fields': ('id', 'name', 'email', 'domain')
        }),
        ('Status', {
            'fields': ('is_active',)
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )

    def get_readonly_fields(self, request, obj=None):
        if obj:
            return self.readonly_fields
        return ('id',)


@admin.register(License)
class LicenseAdmin(admin.ModelAdmin):
    list_display = (
        'license_key',
        'client',
        'plan',
        'is_active',
        'days_remaining',
        'expiry_date',
        'created_at'
    )
    list_filter = ('is_active', 'plan', 'expiry_date', 'created_at')
    search_fields = ('license_key', 'client__name', 'client__email')
    readonly_fields = ('id', 'license_key', 'created_at', 'updated_at')
    actions = ['extend_license_by_30_days', 'mark_as_inactive', 'mark_as_active']

    fieldsets = (
        ('License Information', {
            'fields': ('id', 'license_key', 'client', 'plan')
        }),
        ('Status', {
            'fields': ('is_active', 'expiry_date')
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )

    @admin.action(
        description='Extend selected licenses by 30 days',
        permissions=['change']
    )
    def extend_license_by_30_days(self, request, queryset):
        count = 0
        for license_obj in queryset:
            license_obj.extend_by_days(30)
            count += 1

        self.message_user(
            request,
            ngettext(
                f'{count} license was successfully extended by 30 days.',
                f'{count} licenses were successfully extended by 30 days.',
                count,
            ),
            messages.SUCCESS,
        )

    @admin.action(
        description='Deactivate selected licenses',
        permissions=['change']
    )
    def mark_as_inactive(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(
            request,
            ngettext(
                f'{updated} license was deactivated.',
                f'{updated} licenses were deactivated.',
                updated,
            ),
            messages.SUCCESS,
        )

    @admin.action(
        description='Activate selected licenses',
        permissions=['change']
    )
    def mark_as_active(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(
            request,
            ngettext(
                f'{updated} license was activated.',
                f'{updated} licenses were activated.',
                updated,
            ),
            messages.SUCCESS,
        )

    def days_remaining(self, obj):
        days = obj.days_remaining
        if days > 0:
            return f" {days} days"
        elif obj.is_expired:
            return " Expired"
        else:
            return "⏰ Expires today"
    days_remaining.short_description = 'Validity'


@admin.register(VerificationLog)
class VerificationLogAdmin(admin.ModelAdmin):
    """
    VerificationLog model ke liye read-only admin.
    Yeh logs nahi edit ho sakte, sirf view aur filter kar sakte hain.
    """
    list_display = ('license_key', 'status', 'domain', 'ip_address', 'timestamp')
    list_filter = ('status', 'timestamp', 'domain')
    search_fields = ('license_key', 'ip_address', 'domain')
    readonly_fields = ('id', 'license_key', 'domain', 'ip_address', 'status', 'reason', 'timestamp')

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(Plan)
class PlanAdmin(admin.ModelAdmin):
    list_display = ('name', 'slug', 'price_per_month', 'is_active', 'created_at')
    list_filter = ('is_active',)
    search_fields = ('name', 'slug')
    readonly_fields = ('id', 'created_at', 'updated_at')
    fieldsets = (
        ('Plan Information', {'fields': ('id', 'name', 'slug', 'description', 'price_per_month')}),
        ('Plan Controls', {'fields': ('feature_flags', 'limits', 'module_access', 'is_active')}),
        ('Timestamps', {'fields': ('created_at', 'updated_at'), 'classes': ('collapse',)}),
    )


@admin.register(SubscriptionAuditLog)
class SubscriptionAuditLogAdmin(admin.ModelAdmin):
    list_display = ('action', 'target_type', 'target_id', 'admin_user', 'created_at')
    list_filter = ('action', 'target_type', 'admin_user')
    search_fields = ('target_id', 'details')
    readonly_fields = ('id', 'admin_user', 'action', 'target_type', 'target_id', 'details', 'created_at')

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(RevokedToken)
class RevokedTokenAdmin(admin.ModelAdmin):
    """
    Enterprise JWT revocation list. Admin panel se manually bhi revoke kiya
    ja sakta hai (add permission allowed hai), lekin edit/delete disabled hai
    taaki revocation history tamper na ho.
    """
    list_display = ('jti', 'revoked_by', 'reason', 'revoked_at')
    list_filter = ('revoked_at',)
    search_fields = ('jti', 'reason')
    readonly_fields = ('id', 'revoked_at')

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False