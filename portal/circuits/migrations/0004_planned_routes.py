from django.db import migrations, models


def rename(apps, old, new):
    apps.get_model("circuits", "RouteFile").objects.filter(kind=old).update(kind=new)
    apps.get_model("circuits", "CircuitRoute").objects.filter(trust=old).update(trust=new)


class Migration(migrations.Migration):
    """"Proposed" route files and trust become "planned": "proposed" read as a
    proposal still waiting for review."""

    dependencies = [("circuits", "0003_route_canonical")]

    operations = [
        migrations.RunPython(lambda apps, _s: rename(apps, "proposed", "planned"),
                             lambda apps, _s: rename(apps, "planned", "proposed")),
        migrations.AlterField(
            model_name="routefile", name="kind",
            field=models.CharField(choices=[("as-built", "As-built"), ("planned", "Planned")], max_length=16)),
        migrations.AlterField(
            model_name="circuitroute", name="trust",
            field=models.CharField(choices=[("as-built", "As-built"), ("planned", "Planned"), ("derived", "Derived"),
                                            ("none", "None")], max_length=16)),
    ]
