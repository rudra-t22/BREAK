from django.core.files.storage import default_storage

from .forms import CvForm


def send_cv(request):
    form = CvForm(request.POST, request.FILES)
    if form.is_valid():
        upload = form.cleaned_data["cv"]
        default_storage.save(f"cv/{upload.name}", upload)


def avatar(request):
    picture = request.FILES["picture"]
    default_storage.save(picture.name, picture)
