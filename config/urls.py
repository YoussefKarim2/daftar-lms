# Top-level web addresses: the LMS pages, accounts and the API.

from django.urls import include, path

urlpatterns = [
    path("accounts/", include("accounts.urls")),
    path("api/", include("api.urls")),
    path("", include("lms.urls")),
]
