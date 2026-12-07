# White-Labeling & Theme Customization

Lux is architected with zero hardcoded branding so you can customize it cleanly for internal IT portals or public/commercial deployments.

## Live UI Customization (**Settings -> Branding & White-Label**)

* **Identity:** Product Name, Tagline, Instance Name, Login Headline, Custom Footer Text, Support URL, and a toggle to hide `"Powered by Lux"`.
* **Light / Dark / System Themes:** Built-in zero-flash Light, Dark, and System Auto modes plus curated accent presets or any custom `#RRGGBB` accent color.
* **Logos & Favicon:** Upload separate **Light Mode Logo**, **Dark Mode Logo**, and **Favicon** (`.svg`, `.png`, `.ico`). SVG uploads are checked to reject embedded scripts or event handlers.
* **Custom CSS:** Upload a `custom.css` override stylesheet (or bind-mount `/data/branding/custom.css`) to override any semantic CSS variable (`--bg-canvas`, `--bg-surface`, `--accent`, etc.).
* **Branded Outbound Alerts & Compiled Agent:** Telegram prefixes (`[<BrandName>]`), SMTP `From` names, and compiled agent service/display names automatically reflect your configured brand.

## White-Label Docker Build Args (Optional)

Bake custom agent defaults directly into the compiled Go binaries at image build time:

```bash
docker build \
  --build-arg AGENT_SERVICE_NAME=acme-agent \
  --build-arg AGENT_DISPLAY_NAME="Acme Fleet Agent" \
  -t acme-fleet:latest .
```
