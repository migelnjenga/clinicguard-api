from datetime import datetime

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlmodel import Session, select

from auth import (
    create_access_token,
    get_current_admin,
    get_current_doctor,
    get_current_user,
    get_receptionist_or_above,
    hash_password,
    verify_password,
)

from database.session import (
    create_db_and_tables,
    get_session,
)

from models.audit import AuditLog
from models.patient import Patient, PatientCreate, PatientUpdate
from models.user import User, UserCreate, UserResponse
from seeds import seed_database


# =====================================================
# FASTAPI APP
# =====================================================

app = FastAPI(
    title="ClinicGuard API",
    version="1.0.0",
    description="Secure Patient Management System"
)


# =====================================================
# RATE LIMITING
# =====================================================

limiter = Limiter(
    key_func=get_remote_address
)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)


# =====================================================
# STARTUP
# =====================================================

@app.on_event("startup")
def startup():

    create_db_and_tables()

    seed_database()


# =====================================================
# AUDIT LOGGER
# =====================================================

def create_audit_log(
    session: Session,
    user_id: int,
    action: str,
    endpoint: str,
    method: str,
    ip: str,
    patient_id: int | None = None,
):

    log = AuditLog(
        user_id=user_id,
        patient_id=patient_id,
        action=action,
        endpoint=endpoint,
        method=method,
        ip_address=ip,
    )

    session.add(log)


# =====================================================
# HOME
# =====================================================

@app.get("/")
def home():

    return {
        "message": "ClinicGuard API is running"
    }


# =====================================================
# REGISTER
# =====================================================

@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
def register(
    request: Request,
    user: UserCreate,
    session: Session = Depends(get_session),
):

    existing_user = session.exec(
        select(User).where(
            User.username == user.username
        )
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Username already exists"
        )

    existing_email = session.exec(
        select(User).where(
            User.email == user.email
        )
    ).first()

    if existing_email:
        raise HTTPException(
            status_code=409,
            detail="Email already exists"
        )

    db_user = User(
        username=user.username,
        email=user.email,
        hashed_password=hash_password(user.password),
        full_name=user.full_name,
        role=user.role,
    )

    session.add(db_user)
    session.commit()
    session.refresh(db_user)

    return {
        "message": "User registered successfully",
        "user": db_user,
    }


# =====================================================
# LOGIN
# =====================================================

@app.post("/login")
@limiter.limit("5/minute")
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):

    user = session.exec(
        select(User).where(
            User.username == form_data.username
        )
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not verify_password(
        form_data.password,
        user.hashed_password,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="User account is inactive"
        )

    user.last_login = datetime.utcnow()

    session.add(user)
    session.commit()

    access_token = create_access_token(
        {
            "sub": user.username
        }
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 1800,
        "username": user.username,
        "role": user.role,
    }


# =====================================================
# CURRENT USER
# =====================================================

@app.get("/me")
def get_me(
    current_user: User = Depends(get_current_user),
):

    return current_user
# =====================================================
# CREATE PATIENT
# =====================================================

@app.post("/patients", status_code=status.HTTP_201_CREATED)
@limiter.limit("20/hour")
def create_patient(
    request: Request,
    patient: PatientCreate,
    current_user: User = Depends(get_receptionist_or_above),
    session: Session = Depends(get_session),
):

    # Validate assigned doctor
    if patient.doctor_id is not None:

        doctor = session.get(User, patient.doctor_id)

        if doctor is None:
            raise HTTPException(
                status_code=404,
                detail="Doctor not found"
            )

        if doctor.role not in ["doctor", "admin"]:
            raise HTTPException(
                status_code=400,
                detail="Assigned user is not a doctor"
            )

    db_patient = Patient(
        **patient.model_dump(),
        created_by=current_user.id,
    )

    session.add(db_patient)
    session.commit()
    session.refresh(db_patient)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        patient_id=db_patient.id,
        action="CREATE",
        endpoint="/patients",
        method="POST",
        ip=request.client.host,
    )

    session.commit()

    return db_patient


# =====================================================
# LIST PATIENTS
# =====================================================

@app.get("/patients")
@limiter.limit("30/minute")
def list_patients(
    request: Request,
    current_user: User = Depends(get_receptionist_or_above),
    session: Session = Depends(get_session),
):

    query = select(Patient)

    # Doctors only see patients assigned to them
    if current_user.role == "doctor":
        query = query.where(
            Patient.doctor_id == current_user.id
        )

    patients = session.exec(query).all()

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="LIST",
        endpoint="/patients",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return patients


# =====================================================
# GET SINGLE PATIENT
# =====================================================

@app.get("/patients/{patient_id}")
@limiter.limit("30/minute")
def get_patient(
    request: Request,
    patient_id: int,
    current_user: User = Depends(get_receptionist_or_above),
    session: Session = Depends(get_session),
):

    patient = session.get(Patient, patient_id)

    if patient is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    # Doctors can only view their own patients
    if (
        current_user.role == "doctor"
        and patient.doctor_id != current_user.id
    ):
        raise HTTPException(
            status_code=403,
            detail="Access denied"
        )

    create_audit_log(
        session=session,
        user_id=current_user.id,
        patient_id=patient.id,
        action="VIEW",
        endpoint=f"/patients/{patient.id}",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return patient
# =====================================================
# UPDATE PATIENT
# =====================================================

@app.patch("/patients/{patient_id}")
@limiter.limit("20/hour")
def update_patient(
    request: Request,
    patient_id: int,
    update: PatientUpdate,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):

    patient = session.get(Patient, patient_id)

    if patient is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    # Doctors can only update their assigned patients
    if (
        current_user.role != "admin"
        and patient.doctor_id != current_user.id
    ):
        raise HTTPException(
            status_code=403,
            detail="Access denied"
        )

    update_data = update.model_dump(exclude_unset=True)

    # Validate doctor assignment if changed
    if "doctor_id" in update_data and update_data["doctor_id"] is not None:
        doctor = session.get(User, update_data["doctor_id"])

        if doctor is None:
            raise HTTPException(
                status_code=404,
                detail="Doctor not found"
            )

        if doctor.role not in ["doctor", "admin"]:
            raise HTTPException(
                status_code=400,
                detail="Assigned user must be a doctor"
            )

    for key, value in update_data.items():
        setattr(patient, key, value)

    patient.updated_at = datetime.utcnow()

    session.add(patient)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        patient_id=patient.id,
        action="UPDATE",
        endpoint=f"/patients/{patient.id}",
        method="PATCH",
        ip=request.client.host,
    )

    session.commit()
    session.refresh(patient)

    return patient


# =====================================================
# DELETE PATIENT
# =====================================================

@app.delete("/patients/{patient_id}")
@limiter.limit("10/hour")
def delete_patient(
    request: Request,
    patient_id: int,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    patient = session.get(Patient, patient_id)

    if patient is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    # Log before deleting
    create_audit_log(
        session=session,
        user_id=current_user.id,
        patient_id=patient.id,
        action="DELETE",
        endpoint=f"/patients/{patient.id}",
        method="DELETE",
        ip=request.client.host,
    )

    session.delete(patient)
    session.commit()

    return {
        "message": "Patient deleted successfully"
    }
# =====================================================
# SEARCH PATIENTS
# =====================================================

@app.get("/patients/search")
@limiter.limit("20/minute")
def search_patients(
    request: Request,
    q: str,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):

    query = select(Patient)

    # Doctors only search their own patients
    if current_user.role == "doctor":
        query = query.where(
            Patient.doctor_id == current_user.id
        )

    patients = session.exec(query).all()

    results = []

    for patient in patients:

        full_name = (
            f"{patient.first_name} {patient.last_name}"
        ).lower()

        if (
            q.lower() in full_name
            or q.lower() in patient.phone.lower()
            or (
                patient.email
                and q.lower() in patient.email.lower()
            )
        ):
            results.append(patient)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="SEARCH",
        endpoint="/patients/search",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return results


# =====================================================
# UNASSIGNED PATIENTS
# =====================================================

@app.get("/patients/unassigned")
@limiter.limit("20/minute")
def get_unassigned_patients(
    request: Request,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):

    patients = session.exec(
        select(Patient).where(
            Patient.doctor_id.is_(None)
        )
    ).all()

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="VIEW_UNASSIGNED",
        endpoint="/patients/unassigned",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return patients


# =====================================================
# CLAIM PATIENT
# =====================================================

@app.patch("/patients/{patient_id}/claim")
@limiter.limit("10/hour")
def claim_patient(
    request: Request,
    patient_id: int,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):

    patient = session.get(Patient, patient_id)

    if patient is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    if patient.doctor_id is not None:
        raise HTTPException(
            status_code=400,
            detail="Patient is already assigned to a doctor"
        )

    patient.doctor_id = current_user.id
    patient.updated_at = datetime.utcnow()

    session.add(patient)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        patient_id=patient.id,
        action="CLAIM",
        endpoint=f"/patients/{patient.id}/claim",
        method="PATCH",
        ip=request.client.host,
    )

    session.commit()
    session.refresh(patient)

    return {
        "message": "Patient successfully assigned.",
        "patient": patient,
    }
# =====================================================
# LIST ALL USERS (ADMIN ONLY)
# =====================================================

@app.get("/users", response_model=list[UserResponse])
@limiter.limit("20/minute")
def list_users(
    request: Request,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    users = session.exec(select(User)).all()

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="LIST_USERS",
        endpoint="/users",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return users


# =====================================================
# GET USER BY ID
# =====================================================

@app.get("/users/{user_id}", response_model=UserResponse)
@limiter.limit("20/minute")
def get_user(
    request: Request,
    user_id: int,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    user = session.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="VIEW_USER",
        endpoint=f"/users/{user_id}",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return user


# =====================================================
# CHANGE USER ROLE
# =====================================================

@app.patch("/users/{user_id}/role")
@limiter.limit("10/hour")
def change_user_role(
    request: Request,
    user_id: int,
    new_role: str,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    valid_roles = ["admin", "doctor", "receptionist"]

    if new_role not in valid_roles:
        raise HTTPException(
            status_code=400,
            detail=f"Role must be one of {valid_roles}"
        )

    user = session.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.id == current_user.id:
        raise HTTPException(
            status_code=400,
            detail="You cannot change your own role."
        )

    user.role = new_role

    session.add(user)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="CHANGE_ROLE",
        endpoint=f"/users/{user_id}/role",
        method="PATCH",
        ip=request.client.host,
    )

    session.commit()
    session.refresh(user)

    return {
        "message": f"{user.username} is now a {new_role}"
    }


# =====================================================
# ACTIVATE / DEACTIVATE USER
# =====================================================

@app.patch("/users/{user_id}/status")
@limiter.limit("10/hour")
def change_user_status(
    request: Request,
    user_id: int,
    active: bool,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    user = session.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if user.id == current_user.id and not active:
        raise HTTPException(
            status_code=400,
            detail="You cannot deactivate yourself."
        )

    user.is_active = active

    session.add(user)

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="CHANGE_STATUS",
        endpoint=f"/users/{user_id}/status",
        method="PATCH",
        ip=request.client.host,
    )

    session.commit()
    session.refresh(user)

    return {
        "message": f"User {'activated' if active else 'deactivated'} successfully."
    }


# =====================================================
# VIEW AUDIT LOGS
# =====================================================

@app.get("/auditlogs")
@limiter.limit("20/minute")
def get_audit_logs(
    request: Request,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):

    logs = session.exec(
        select(AuditLog)
    ).all()

    create_audit_log(
        session=session,
        user_id=current_user.id,
        action="VIEW_AUDIT_LOGS",
        endpoint="/auditlogs",
        method="GET",
        ip=request.client.host,
    )

    session.commit()

    return logs


# =====================================================
# HEALTH CHECK
# =====================================================

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "application": "ClinicGuard API",
        "version": "1.0.0"
    }


