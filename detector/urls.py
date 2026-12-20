from django.urls import path
from . import views

urlpatterns = [
    path('', views.lab_page, name='lab_page'),
    path('legacy/', views.test_page, name='test_page'),
]
