from datetime import date
from sqlmodel import Session, select

from database.session import engine
from auth import hash_password
from models.user import User
from models.patient import Patient


def seed_database():
    with Session(engine) as session:

        # Check if users already exist
        existing_user = session.exec(select(User)).first()

        if existing_user:
            print("Database already seeded.")
            return

        # ===========================
        # Create Admin
        # ===========================
        admin = User(
            username="admin",
            email="admin@clinicguard.com",
            hashed_password=hash_password("Admin123!"),
            full_name="System Administrator",
            role="admin",
            is_active=True,
        )

        # ===========================
        # Create Doctor
        # ===========================
        doctor = User(
            username="doctor1",
            email="doctor1@clinicguard.com",
            hashed_password=hash_password("Doctor123!"),
            full_name="Dr. Sarah Wanjiku",
            role="doctor",
            is_active=True,
        )

        # ===========================
        # Create Receptionist
        # ===========================
        receptionist = User(
            username="reception1",
            email="reception1@clinicguard.com",
            hashed_password=hash_password("Reception123!"),
            full_name="Jane Reception",
            role="receptionist",
            is_active=True,
        )

        session.add(admin)
        session.add(doctor)
        session.add(receptionist)

        session.commit()

        session.refresh(admin)
        session.refresh(doctor)
        session.refresh(receptionist)

        # ===========================
        # Create Sample Patient
        # ===========================
        patient = Patient(
            first_name="John",
            last_name="Doe",
            date_of_birth=date(1995, 1, 1),
            phone="0712345678",
            email="john@example.com",
            address="Nairobi",
            medical_notes="No known allergies",
            doctor_id=doctor.id,
            created_by=admin.id,
        )

        session.add(patient)
        session.commit()

        print("Database seeded successfully!")


if __name__ == "__main__":
    seed_database()