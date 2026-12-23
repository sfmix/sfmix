"""Part types and locations move to NetBox (design doc 022, step 1b). Names are kept;
the NetBox ids are filled in once, after this runs."""
import django.db.models.functions.text
from django.db import migrations, models


def keep_names(apps, schema_editor):
    PartNeed = apps.get_model("work", "PartNeed")
    for n in PartNeed.objects.select_related("part", "place__operator"):
        n.part_name, n.is_tool = n.part.name, n.part.kind == "tool"
        if n.place:
            p = n.place
            n.location_name = (p.operator.name or p.operator.email) if p.operator else p.name or p.site + " cabinet"
        n.save()


class Migration(migrations.Migration):
    dependencies = [("work", "0003_full_history")]

    operations = [
        migrations.AlterModelOptions(name="partneed", options={}),
        migrations.AddField("partneed", "part_key", models.CharField(
            db_index=True, default="", help_text="NetBox type: module:<id> or device:<id>", max_length=32), preserve_default=False),
        migrations.AddField("partneed", "part_name", models.CharField(default="", max_length=200), preserve_default=False),
        migrations.AddField("partneed", "is_tool", models.BooleanField(
            default=False, help_text="Carried once on a trip, however many items need it")),
        migrations.AddField("partneed", "location_name", models.CharField(blank=True, max_length=200)),
        migrations.AddField("partneed", "location_id", models.IntegerField(
            blank=True, help_text="NetBox location id", null=True)),
        migrations.RunPython(keep_names, elidable=True),
        migrations.RemoveField("partneed", "part"),
        migrations.RemoveField("partneed", "place"),
        migrations.DeleteModel("Part"),
        migrations.DeleteModel("Place"),
        migrations.AlterModelOptions(name="partneed", options={
            "ordering": [django.db.models.functions.text.Lower("part_name"), "id"]}),
    ]
