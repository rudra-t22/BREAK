import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def key():
    return models.BigAutoField(primary_key=True, serialize=False)


def person(**extra):
    extra.setdefault("on_delete", django.db.models.deletion.CASCADE)
    return models.ForeignKey(to=settings.AUTH_USER_MODEL, **extra)


def course():
    return models.ForeignKey(to="courses.course", on_delete=django.db.models.deletion.CASCADE)


class Migration(migrations.Migration):
    initial = True
    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            "Profile",
            [
                ("id", key()),
                ("role", models.CharField(choices=[("student", "Student"), ("tutor", "Tutor")], default="student", max_length=10)),
                ("credits", models.PositiveIntegerField(default=0)),
                ("user", models.OneToOneField(to=settings.AUTH_USER_MODEL, on_delete=django.db.models.deletion.CASCADE)),
            ],
        ),
        migrations.CreateModel(
            "Course",
            [
                ("id", key()),
                ("title", models.CharField(max_length=120)),
                ("summary", models.TextField()),
                ("cost", models.PositiveIntegerField(default=1)),
                ("tutor", person()),
            ],
        ),
        migrations.CreateModel("Enrolment", [("id", key()), ("student", person()), ("course", course())]),
        migrations.AddConstraint(
            "enrolment", models.UniqueConstraint(fields=("student", "course"), name="one_seat_each")
        ),
        migrations.CreateModel(
            "Homework",
            [
                ("id", key()),
                ("answer", models.TextField()),
                ("feedback", models.TextField(blank=True)),
                ("student", person()),
                ("course", course()),
            ],
        ),
        migrations.CreateModel(
            "Remark",
            [("id", key()), ("text", models.TextField(max_length=2000)), ("course", course()), ("author", person())],
        ),
        migrations.CreateModel(
            "Notice",
            [("id", key()), ("headline", models.CharField(max_length=140)), ("created", models.DateTimeField(auto_now_add=True))],
        ),
        migrations.CreateModel(
            "GiftCode",
            [
                ("id", key()),
                ("code", models.CharField(max_length=40, unique=True)),
                ("worth", models.PositiveIntegerField()),
                ("redeemed_by", person(null=True, blank=True, on_delete=django.db.models.deletion.SET_NULL)),
            ],
        ),
    ]
