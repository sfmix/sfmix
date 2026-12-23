from django import forms

from . import sites
from .models import Operator, WorkItem


class ItemForm(forms.ModelForm):
    """Status is not here: it changes through its own action on the item page."""

    sites = forms.MultipleChoiceField(required=False)

    class Meta:
        model = WorkItem
        fields = ["title", "description", "priority", "needs_visit", "owner", "due", "people_needed", "hours"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        used = self.instance.site_codes if self.instance.pk else []
        # A code the site list no longer has stays valid on items that use it.
        codes = sites.codes()
        self.fields["sites"].choices = [(c, c) for c in codes + [c for c in used if c not in codes]]
        self.initial.setdefault("sites", used)
        keep = self.instance.owner_id
        self.fields["owner"].queryset = (Operator.objects.filter(active=True)
                                         | Operator.objects.filter(pk=keep)).distinct()

    def clean_title(self):
        return " ".join(self.cleaned_data["title"].split())
