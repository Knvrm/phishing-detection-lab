from django.shortcuts import render


def test_page(request):
    return render(request, 'detector/test.html')


def lab_page(request):
    return render(request, 'detector/lab.html')
