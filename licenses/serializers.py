"""
Serializers for License API endpoints.

Yeh DRF serializers hain jo model data ko JSON me convert karte hain.
"""

from rest_framework import serializers
from .models import Client, License, VerificationLog, Plan, SubscriptionAuditLog


class PlanSerializer(serializers.ModelSerializer):
    """Plan model serializer"""
    owner_company_name = serializers.CharField(source='owner_company.name', read_only=True, default=None)

    class Meta:
        model = Plan
        fields = [
            'id',
            'slug',
            'name',
            'description',
            'price_per_month',
            'feature_flags',
            'limits',
            'module_access',
            'is_active',
            'owner_company',
            'owner_company_name',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_at', 'updated_at', 'owner_company_name']

class ClientSerializer(serializers.ModelSerializer):
    """Client model ke liye serializer"""
    
    class Meta:
        model = Client
        fields = ['id', 'name', 'email', 'domain', 'is_active', 'created_at']
        read_only_fields = ['id', 'created_at']


class CompanySerializer(serializers.ModelSerializer):
    primary_admin_email = serializers.EmailField(source='primary_admin.email', read_only=True)

    class Meta:
        model = Client
        fields = ['id', 'name', 'email', 'domain', 'state', 'country', 'time_zone', 'address', 'tax_id', 'phone', 'settings', 'primary_admin_email', 'is_active', 'created_at']
        read_only_fields = ['id', 'created_at', 'primary_admin_email']


class CompanyCreateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255)
    state = serializers.CharField(max_length=100, required=False, allow_blank=True)
    country = serializers.CharField(max_length=100, required=False, allow_blank=True)
    time_zone = serializers.CharField(max_length=100, required=False, allow_blank=True)
    address = serializers.CharField(required=False, allow_blank=True)
    tax_id = serializers.CharField(required=False, allow_blank=True)
    phone = serializers.CharField(required=False, allow_blank=True)
    email = serializers.EmailField(required=True)
    admin_email = serializers.EmailField(required=True)
    admin_password = serializers.CharField(write_only=True, required=True)
    admin_confirm_password = serializers.CharField(write_only=True, required=True)

    def validate(self, attrs):
        if attrs.get('admin_password') != attrs.get('admin_confirm_password'):
            raise serializers.ValidationError('Admin passwords do not match')
        return attrs


class LicenseCreateSerializer(serializers.Serializer):
    company = serializers.CharField(required=True)
    plan = serializers.SlugRelatedField(
        slug_field='slug',
        queryset=Plan.objects.filter(is_active=True),
        required=True,
    )
    product_name = serializers.CharField(required=False, allow_blank=True)
    purchase_date = serializers.DateField(required=False)
    expiration_date = serializers.DateField(required=True)
    total_user_access = serializers.IntegerField(required=False, default=1)
    location = serializers.CharField(required=False, allow_blank=True)
    description = serializers.CharField(required=False, allow_blank=True)
    module_access = serializers.JSONField(required=False, default=dict)
    role_limits = serializers.JSONField(required=False, default=dict)


class EnterpriseGenerateSerializer(serializers.Serializer):
    plan_id = serializers.UUIDField(required=True)
    max_super_admins = serializers.IntegerField(required=False, default=1)
    max_company_admins = serializers.IntegerField(required=False, default=1)
    max_users = serializers.IntegerField(required=False, default=1)
    feature_access = serializers.JSONField(required=False, default=dict)
    location_restriction = serializers.ListField(child=serializers.CharField(), required=False, default=list)
    concurrent_session_limit = serializers.IntegerField(required=False, default=1)
    expiry_days = serializers.IntegerField(required=False, default=365)


class LicenseSerializer(serializers.ModelSerializer):
    """License model ke liye serializer"""
    client_name = serializers.CharField(source='client.name', read_only=True)
    plan_name = serializers.CharField(source='plan.name', read_only=True)
    plan_slug = serializers.CharField(source='plan.slug', read_only=True)
    plan_details = PlanSerializer(source='plan', read_only=True)
    effective_feature_flags = serializers.SerializerMethodField()
    effective_limits = serializers.SerializerMethodField()
    effective_module_access = serializers.SerializerMethodField()
    days_remaining = serializers.SerializerMethodField()
    is_expired = serializers.SerializerMethodField()

    class Meta:
        model = License
        fields = [
            'id',
            'license_key',
            'client',
            'client_name',
            'plan',
            'plan_name',
            'plan_slug',
            'plan_details',
            'feature_flags',
            'limits',
            'module_access',
            'effective_feature_flags',
            'effective_limits',
            'effective_module_access',
            'is_active',
            'is_suspended',
            'suspension_reason',
            'auto_renew',
            'renewal_cycle',
            'expiry_date',
            'days_remaining',
            'is_expired',
            'created_at'
        ]
        read_only_fields = ['id', 'license_key', 'created_at']

    def get_days_remaining(self, obj):
        return obj.days_remaining

    def get_is_expired(self, obj):
        return obj.is_expired

    def get_effective_feature_flags(self, obj):
        return obj.feature_flags or obj.plan.feature_flags

    def get_effective_limits(self, obj):
        return obj.limits or obj.plan.limits

    def get_effective_module_access(self, obj):
        return obj.module_access or obj.plan.module_access

class LicenseVerificationSerializer(serializers.Serializer):
    """
    License verification ke liye input serializer.
    Client ye data bhejega verification request me.
    """
    license_key = serializers.CharField(max_length=50, required=True)
    domain = serializers.CharField(
        max_length=255,
        required=False,
        allow_blank=True,
        allow_null=True,
        default='',
    )

    def validate_license_key(self, value):
        """License key validate karo"""
        if not value or len(value.strip()) == 0:
            raise serializers.ValidationError("License key cannot be empty")
        return value.strip()


class ClientLicenseCreateSerializer(serializers.Serializer):
    """Admin API serializer for creating client and license together."""
    name = serializers.CharField(max_length=255, required=True)
    email = serializers.EmailField(required=True)
    domain = serializers.CharField(max_length=255, required=False, allow_blank=True)
    plan = serializers.SlugRelatedField(
        slug_field='slug',
        queryset=Plan.objects.filter(is_active=True),
        default='basic'
    )
    expiry_days = serializers.IntegerField(required=False, default=30, min_value=1)
    client_is_active = serializers.BooleanField(required=False, default=True)
    license_is_active = serializers.BooleanField(required=False, default=True)
    auto_renew = serializers.BooleanField(required=False, default=True)
    renewal_cycle = serializers.ChoiceField(choices=[('monthly', 'Monthly'), ('yearly', 'Yearly')], default='monthly')
    feature_flags = serializers.JSONField(required=False, default=dict)
    limits = serializers.JSONField(required=False, default=dict)
    module_access = serializers.JSONField(required=False, default=dict)

    def validate_email(self, value):
        if Client.objects.filter(email=value).exists():
            raise serializers.ValidationError("Client with this email already exists.")
        return value


class RenewLicenseSerializer(serializers.Serializer):
    """Renew license admin action serializer"""
    license_key = serializers.CharField(max_length=50, required=True)
    extend_days = serializers.IntegerField(default=30, min_value=1)
    reactivate = serializers.BooleanField(default=False)
    suspension_reason = serializers.CharField(required=False, allow_blank=True)


class LicenseUpdateSerializer(serializers.Serializer):
    """Serializer for updating license fields (limits, features, modules)"""
    feature_flags = serializers.JSONField(required=False)
    limits = serializers.JSONField(required=False)
    module_access = serializers.JSONField(required=False)
    is_active = serializers.BooleanField(required=False)
    is_suspended = serializers.BooleanField(required=False)
    suspension_reason = serializers.CharField(required=False, allow_blank=True)
    auto_renew = serializers.BooleanField(required=False)
    renewal_cycle = serializers.ChoiceField(choices=[('monthly', 'Monthly'), ('yearly', 'Yearly')], required=False)


class SubscriptionAuditLogSerializer(serializers.ModelSerializer):
    """Audit log serializer"""

    class Meta:
        model = SubscriptionAuditLog
        fields = ['id', 'admin_user', 'action', 'target_type', 'target_id', 'details', 'created_at']
        read_only_fields = fields


class VerificationLogSerializer(serializers.ModelSerializer):
    """VerificationLog model ke liye serializer"""
    
    class Meta:
        model = VerificationLog
        fields = ['id', 'license_key', 'domain', 'ip_address', 'status', 'reason', 'timestamp']
        read_only_fields = fields


class AuthLoginSerializer(serializers.Serializer):
    """Serializer for Super Admin login using email + password."""
    email = serializers.EmailField(required=True)
    password = serializers.CharField(write_only=True, required=True)


class ProfileSerializer(serializers.Serializer):
    id = serializers.IntegerField(read_only=True)
    username = serializers.CharField(read_only=True)
    email = serializers.EmailField(read_only=True)
    is_staff = serializers.BooleanField(read_only=True)
    is_superuser = serializers.BooleanField(read_only=True)
