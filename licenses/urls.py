from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from .views import (
    VerifyLicenseView,
    admin_login,
    auth_login,
    auth_logout,
    auth_profile,
    create_client_license,
    plan_list_create,
    plan_detail,
    renew_license,
    update_license,
    companies_dashboard,
    companies_list_create,
    company_detail,
    licenses_list_create,
    license_detail,
    license_activate,
    license_disable,
    license_extend,
    product_modules,
    enterprise_plans,
    generate_enterprise_license,
    revoke_enterprise_license,
)

app_name = "licenses"

urlpatterns = [
    # Authentication
    path("auth/login/", auth_login, name="auth-login"),
    # FIX: admin_login view banaya gaya tha lekin kabhi urlpatterns me wire
    # nahi hua tha - dead code. Ab route add kar diya (superuser/staff ke
    # username+password login ke liye, auth_login se alag path).
    path("auth/admin-login/", admin_login, name="admin-login"),
    path("auth/token/refresh/", TokenRefreshView.as_view(), name="token-refresh"),
    path("auth/logout/", auth_logout, name="auth-logout"),
    path("auth/profile/", auth_profile, name="auth-profile"),

    # Admin APIs
    path("admin/create-client-license/", create_client_license, name="create-client-license"),
    path("admin/plans/", plan_list_create, name="plan-list-create"),
    path("admin/plans/<slug:slug>/", plan_detail, name="plan-detail"),
    path("admin/renew-license/", renew_license, name="renew-license"),
    path("admin/licenses/<str:license_key>/", update_license, name="update-license"),

    # Companies
    path("companies/dashboard/", companies_dashboard, name="companies-dashboard"),
    path("companies/", companies_list_create, name="companies-list-create"),
    path("companies/<uuid:company_id>/", company_detail, name="company-detail"),

    # Subscriptions / Licenses
    # NOTE: license_id yahan str hai (id UUID ya license_key dono accept
    # karta hai - _get_license_by_id_or_key() views.py me handle karta hai).
    path("subscriptions/licenses/", licenses_list_create, name="licenses-list-create"),
    path("subscriptions/licenses/<str:license_id>/", license_detail, name="license-detail"),
    path("subscriptions/licenses/<str:license_id>/activate/", license_activate, name="license-activate"),
    path("subscriptions/licenses/<str:license_id>/disable/", license_disable, name="license-disable"),
    path("subscriptions/licenses/<str:license_id>/extend/", license_extend, name="license-extend"),

    # Product modules and enterprise
    path("companies/product-modules/", product_modules, name="product-modules"),
    path("enterprise/plans/", enterprise_plans, name="enterprise-plans"),
    path("companies/<uuid:company_id>/generate-license/", generate_enterprise_license, name="generate-enterprise-license"),
    path("enterprise/revoke/", revoke_enterprise_license, name="revoke-enterprise-license"),

    # License APIs
    path("verify-license/", VerifyLicenseView.as_view(), name="verify-license"),
]