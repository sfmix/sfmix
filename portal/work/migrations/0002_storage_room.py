from django.db import migrations


def add(apps, schema_editor):
    apps.get_model("work", "Place").objects.create(kind="storage", name="SFMIX storage, Hurricane Electric FMT2")


class Migration(migrations.Migration):
    dependencies = [("work", "0001_initial")]
    operations = [migrations.RunPython(add, migrations.RunPython.noop)]
