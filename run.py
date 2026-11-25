import os

from app import create_app
from app.extensions import db
from app.services.seed_service import seed_reference_data

app = create_app(os.environ.get("FLASK_ENV", "development"))


@app.cli.command("seed")
def seed_command():
    """Seed reference MITRE ATT&CK, scoring rules, and TI provider configurations."""
    seed_reference_data()
    print("Reference data seeded.")


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed_reference_data()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=app.config.get("DEBUG", False))
