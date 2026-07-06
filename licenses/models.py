"""
Models for License Management System.

Client Model: License customers ko represent karta hai
License Model: Actual license keys ko store karta hai
VerificationLog Model: Har license verification attempt ka log rakhta hai
"""

import uuid
from datetime import timedelta
from django.db import models
from django.utils import timezone
from django.core.validators import URLValidator, validate_email
from django.contrib.auth import get_user_model
from django.core.serializers.json import DjangoJSONEncoder


class Plan(models.Model):
    """
    SaaS subscription plan model.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug = models.SlugField(max_length=50, unique=True, help_text="Plan ka unique slug")
    name = models.CharField(max_length=100, help_text="Plan ka display name")
    description = models.TextField(blank=True, help_text="Plan description")
    price_per_month = models.DecimalField(max_digits=10, decimal_places=2, default=0.00)
    feature_flags = models.JSONField(default=dict, blank=True, help_text="Plan ke feature flags")
    limits = models.JSONField(default=dict, blank=True, help_text="Plan ke usage limits")
    module_access = models.JSONField(default=dict, blank=True, help_text="Plan ke module access settings")
    is_active = models.BooleanField(default=True, db_index=True, help_text="Plan active hai ya nahi")
    owner_company=models.ForeignKey(
        'Client',
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name='custom_plans',
        help_text="Agar ye ek company-specific custom plan hai, to us company ka reference. Shared plans (basic/pro/elite) ke liye null rahega."
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['price_per_month', 'name']
        indexes = [
            models.Index(fields=['slug']),
            models.Index(fields=['is_active']),
        ]

    def __str__(self):
        return f"{self.name} ({self.slug})"


class SubscriptionAuditLog(models.Model):
    """
    Subscription admin actions ke liye audit log.
    """
    ACTION_CHOICES = [
        ('create_client', 'Create Client'),
        ('create_license', 'Create License'),
        ('renew_license', 'Renew License'),
        ('change_plan', 'Change Plan'),
        ('update_license', 'Update License'),
        ('suspend_license', 'Suspend License'),
        ('reactivate_license', 'Reactivate License'),
        ('create_plan', 'Create Plan'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    admin_user = models.ForeignKey(
        get_user_model(),
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        help_text="Admin user jo action liya"
    )
    action = models.CharField(max_length=50, choices=ACTION_CHOICES)
    target_type = models.CharField(max_length=50)
    target_id = models.CharField(max_length=100, blank=True)
    details = models.JSONField(default=dict, blank=True, encoder=DjangoJSONEncoder)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['action', 'target_type']),
            models.Index(fields=['admin_user']),
        ]

    def __str__(self):
        return f"{self.action} - {self.target_type} ({self.target_id})"


class Client(models.Model):
    """
    Client model - License customer ka information store karta hai
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255, help_text="Client company ka naam")
    email = models.EmailField(unique=True, validators=[validate_email])
    domain = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Client ka domain (optional) - agar domain lock karna hai"
    )
    state = models.CharField(max_length=100, blank=True, help_text="Region/state of company")
    country = models.CharField(max_length=100, blank=True, help_text="Country")
    time_zone = models.CharField(max_length=100, blank=True, help_text="Time zone")
    address = models.TextField(blank=True, help_text="Company address")
    tax_id = models.CharField(max_length=100, blank=True, help_text="Tax ID / GST / License No")
    phone = models.CharField(max_length=50, blank=True, help_text="Contact phone")
    settings = models.JSONField(default=dict, blank=True, help_text="Arbitrary company settings")
    primary_admin = models.ForeignKey(
        'auth.User',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        help_text='Primary admin user for this company'
    )
    is_active = models.BooleanField(default=True, help_text="Client active hai ya nahi")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['email']),
            models.Index(fields=['domain']),
            models.Index(fields=['is_active']),
        ]

    def __str__(self):
        return f"{self.name} ({self.email})"


class License(models.Model):
    """
    License model - Actual license keys store karta hai
    """
    PLAN_CHOICES = [
        ('basic', 'Basic Plan'),
        ('pro', 'Professional Plan'),
        ('enterprise', 'Enterprise Plan'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    license_key = models.CharField(
        max_length=50,
        unique=True,
        db_index=True,
        help_text="Unique license key (auto-generated)"
    )
    client = models.ForeignKey(
        Client,
        on_delete=models.CASCADE,
        related_name='licenses',
        help_text="License kis client ke liye hai"
    )
    is_active = models.BooleanField(
        default=True,
        db_index=True,
        help_text="License active hai ya nahi"
    )
    plan = models.ForeignKey(
        Plan,
        on_delete=models.PROTECT,
        related_name='licenses',
        help_text="License ka assigned plan"
    )
    feature_flags = models.JSONField(
        default=dict,
        blank=True,
        help_text="Effective feature flags for this license"
    )
    limits = models.JSONField(
        default=dict,
        blank=True,
        help_text="Effective usage limits for this license"
    )
    module_access = models.JSONField(
        default=dict,
        blank=True,
        help_text="Module-level access settings for this license"
    )
    is_suspended = models.BooleanField(
        default=False,
        db_index=True,
        help_text="License temporarily suspended hai ya nahi"
    )
    suspension_reason = models.CharField(
        max_length=255,
        blank=True,
        help_text="Suspension ka reason"
    )
    auto_renew = models.BooleanField(
        default=True,
        help_text="License automatically renew karegi ya nahi"
    )
    renewal_cycle = models.CharField(
        max_length=20,
        choices=[('monthly', 'Monthly'), ('yearly', 'Yearly')],
        default='monthly',
        help_text="Renewal cycle"
    )
    expiry_date = models.DateTimeField(
        db_index=True,
        help_text="License expiry date"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['license_key']),
            models.Index(fields=['is_active', 'expiry_date']),
            models.Index(fields=['client', 'is_active']),
        ]

    def __str__(self):
        return f"{self.license_key} - {self.client.name} ({self.plan})"

    def save(self, *args, **kwargs):
        if not self.license_key:
            self.license_key = f"LIC-{uuid.uuid4().hex[:16].upper()}"
        super().save(*args, **kwargs)

    @property
    def is_expired(self):
        return timezone.now() > self.expiry_date

    @property
    def days_remaining(self):
        if self.is_expired:
            return 0
        delta = self.expiry_date - timezone.now()
        return delta.days

    def extend_by_days(self, days):
        self.expiry_date = self.expiry_date + timedelta(days=days)
        self.save(update_fields=['expiry_date'])


class RevokedToken(models.Model):
    """
    Enterprise JWT license tokens ke liye revocation list.

    JWT stateless hote hain isliye expiry se pehle unhe "cancel" karne ka
    koi built-in tarika nahi hota. Yeh table har revoke hue token ka `jti`
    (JWT ID, generate_enterprise_license me set hota hai) store karti hai -
    verify karte waqt is table me jti check kiya jata hai; agar mil jaye to
    token ko invalid maan liya jata hai, chahe uski expiry abhi baaki ho.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    jti = models.CharField(max_length=64, unique=True, db_index=True, help_text="Revoked JWT ka jti claim")
    revoked_by = models.ForeignKey(
        get_user_model(),
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        help_text="Kis admin ne revoke kiya"
    )
    reason = models.CharField(max_length=255, blank=True, help_text="Revoke karne ka reason")
    revoked_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-revoked_at']

    def __str__(self):
        return f"Revoked jti={self.jti} at {self.revoked_at}"


class VerificationLog(models.Model):
    """
    Verification log model - Har license verification attempt ka record
    """
    STATUS_CHOICES = [
        ('success', 'Verification Success'),
        ('failed', 'Verification Failed'),
        ('expired', 'License Expired'),
        ('inactive', 'License Inactive'),
        ('domain_mismatch', 'Domain Mismatch'),
        ('not_found', 'License Not Found'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    license_key = models.CharField(max_length=50, db_index=True)
    domain = models.CharField(max_length=255, blank=True, null=True)
    ip_address = models.GenericIPAddressField(help_text="Request ka IP address")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, db_index=True)
    reason = models.TextField(blank=True, help_text="Failure ka reason (agar failed ho)")
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['license_key', 'status']),
            models.Index(fields=['ip_address', 'timestamp']),
        ]

    def __str__(self):
        return f"{self.license_key} - {self.status} - {self.timestamp}"