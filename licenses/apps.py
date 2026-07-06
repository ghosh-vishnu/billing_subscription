"""
App configuration for licenses application.
"""
from django.apps import AppConfig


class LicensesConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'licenses'
    verbose_name = 'License Management System'
