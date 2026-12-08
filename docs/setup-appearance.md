# Appearance & Theme Customization

Lux is architected to be fully customizable for internal IT portals or custom-branded deployments.

## Live UI Customization (**Settings -> Appearance**)

* **Identity:** Product Name, Tagline (default `Asset Management`), Instance Name, Login Headline, Custom Footer Text, Support URL, and a toggle to hide `"Powered by Lux"`.
* **Light / Dark / System Themes:** Built-in zero-flash Light, Dark, and System Auto modes plus curated accent presets or any custom `#RRGGBB` accent color.
* **Logos & Favicon:** Upload separate **Light Mode Logo**, **Dark Mode Logo**, and **Favicon** (`.svg`, `.png`, `.ico`). SVG uploads are checked to reject embedded scripts or event handlers.
* **Custom CSS:** Upload a `custom.css` override stylesheet (or bind-mount `/data/branding/custom.css`) to override any semantic CSS variable (`--bg-canvas`, `--bg-surface`, `--accent`, etc.).
* **Custom Alerts & Compiled Agent:** Outbound alert prefixes (`[<BrandName>]`), SMTP `From` names, and compiled agent service/display names automatically reflect your configured brand.

## Custom Agent Docker Build Args (Optional)

Bake custom agent defaults directly into the compiled Go binaries at image build time:

```bash
docker build \
  --build-arg AGENT_SERVICE_NAME=acme-agent \
  --build-arg AGENT_DISPLAY_NAME="Acme Asset Agent" \
  -t acme-assets:latest .
```
