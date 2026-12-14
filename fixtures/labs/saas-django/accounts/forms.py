from django import forms


class RegisterForm(forms.Form):
    tenant_name = forms.CharField(max_length=120, label="Workspace name")
    username = forms.CharField(max_length=150, label="Username (email)")
    password = forms.CharField(widget=forms.PasswordInput, label="Password")
    confirm = forms.CharField(
        widget=forms.PasswordInput, label="Confirm password"
    )

    def clean(self):
        cleaned = super().clean()
        password = cleaned.get("password") or ""
        confirm = cleaned.get("confirm") or ""
        if password and confirm and password != confirm:
            self.add_error("confirm", "Passwords do not match.")
        if password and len(password) < 8:
            self.add_error("password", "Password must be at least 8 characters.")
        return cleaned


class SettingsForm(forms.Form):
    tenant_name = forms.CharField(max_length=120, label="Workspace name")


class PasswordResetRequestForm(forms.Form):
    username = forms.CharField(max_length=150, label="Username (email)")


class PasswordResetConfirmForm(forms.Form):
    password = forms.CharField(widget=forms.PasswordInput, label="New password")
    confirm = forms.CharField(
        widget=forms.PasswordInput, label="Confirm new password"
    )

    def clean(self):
        cleaned = super().clean()
        password = cleaned.get("password") or ""
        confirm = cleaned.get("confirm") or ""
        if password and confirm and password != confirm:
            self.add_error("confirm", "Passwords do not match.")
        if password and len(password) < 8:
            self.add_error("password", "Password must be at least 8 characters.")
        return cleaned
