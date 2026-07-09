import os
import uuid
from datetime import datetime, timedelta
from typing import List, Optional, Union
from enum import Enum as PyEnum

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    status,
    UploadFile,
    File,
    Form,
    Query,
)
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field
from sqlmodel import (
    SQLModel,
    Field as SQLField,
    create_engine,
    Session,
    select,
    Relationship,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload
from starlette.responses import FileResponse
from pathlib import Path

# --- Configuration ---
# 실제 프로덕션 환경에서는 환경 변수(.env 파일 등)를 통해 관리해야 합니다.
# 예시를 위해 여기에 직접 값을 설정합니다.
SECRET_KEY = os.getenv("SECRET_KEY", "your-super-secret-key-please-change-this-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60  # 토큰 만료 시간 60분

# 데이터베이스 URL (SQLite 사용, PostgreSQL 등으로 변경 가능)
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./portfolio.db")

# 파일 업로드 설정 (QA 9)
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)  # 업로드 디렉토리 생성
MAX_FILE_SIZE_MB = 10  # 최대 파일 크기 10MB
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".doc", ".docx", ".txt"} # 허용된 파일 확장자

# --- Security Utilities ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def verify_password(plain_password, hashed_password):
    """평문 비밀번호와 해시된 비밀번호를 비교합니다."""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password):
    """비밀번호를 해시합니다."""
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """JWT 액세스 토큰을 생성합니다."""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


# --- Database Setup ---
engine = create_engine(DATABASE_URL, echo=False) # echo=True로 설정하면 SQL 쿼리 로그를 볼 수 있습니다.


def create_db_and_tables():
    """데이터베이스 테이블을 생성합니다."""
    SQLModel.metadata.create_all(engine)


def get_session():
    """데이터베이스 세션을 제공하는 의존성 주입 함수입니다."""
    with Session(engine) as session:
        yield session


# --- Enums ---
class UserType(str, PyEnum):
    STUDENT = "STUDENT"
    RECRUITER = "RECRUITER"
    ADMIN = "ADMIN"


class Visibility(str, PyEnum):
    PUBLIC = "PUBLIC"
    PRIVATE = "PRIVATE"


class SectionType(str, PyEnum):
    PROJECTS = "PROJECTS"
    EXPERIENCE = "EXPERIENCE"
    SKILLS = "SKILLS"
    EDUCATION = "EDUCATION"
    CERTIFICATIONS = "CERTIFICATIONS"
    AWARDS = "AWARDS"
    CUSTOM = "CUSTOM"


class ItemType(str, PyEnum):
    PROJECT = "PROJECT"
    EXPERIENCE = "EXPERIENCE"
    SKILL_ENTRY = "SKILL_ENTRY"
    EDUCATION_ENTRY = "EDUCATION_ENTRY"
    CERTIFICATION_ENTRY = "CERTIFICATION_ENTRY"
    AWARD_ENTRY = "AWARD_ENTRY"


class MediaType(str, PyEnum):
    IMAGE = "IMAGE"
    VIDEO_LINK = "VIDEO_LINK"
    FILE = "FILE"


class ProficiencyLevel(str, PyEnum):
    BEGINNER = "BEGINNER"
    INTERMEDIATE = "INTERMEDIATE"
    ADVANCED = "ADVANCED"


class AccessStatus(str, PyEnum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


# --- Models (SQLModel) ---
# SQLModel은 SQLAlchemy와 Pydantic을 결합하여 모델 정의를 간소화합니다.
class User(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    email: EmailStr = SQLField(unique=True, index=True)
    password_hash: str
    user_type: UserType
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    student_profile: Optional["StudentProfile"] = Relationship(back_populates="user")
    recruiter_profile: Optional["RecruiterProfile"] = Relationship(back_populates="user")


class StudentProfile(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    user_id: uuid.UUID = SQLField(foreign_key="user.id", unique=True)
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    phone_number: Optional[str] = None
    bio: Optional[str] = None
    profile_picture_url: Optional[str] = None
    public_portfolio_url: Optional[str] = None
    visibility: Visibility = Visibility.PUBLIC
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    user: User = Relationship(back_populates="student_profile")
    portfolio_sections: List["PortfolioSection"] = Relationship(back_populates="student_profile")
    student_skills: List["StudentSkill"] = Relationship(back_populates="student_profile")
    access_grants_given: List["AccessGrant"] = Relationship(back_populates="student_profile")


class RecruiterProfile(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    user_id: uuid.UUID = SQLField(foreign_key="user.id", unique=True)
    company_name: Optional[str] = None
    department: Optional[str] = None
    contact_person: Optional[str] = None
    company_logo_url: Optional[str] = None
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    user: User = Relationship(back_populates="recruiter_profile")
    access_grants_received: List["AccessGrant"] = Relationship(back_populates="recruiter_profile")


class PortfolioSection(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    student_profile_id: uuid.UUID = SQLField(foreign_key="studentprofile.id")
    title: str
    order_index: int
    section_type: SectionType
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    student_profile: StudentProfile = Relationship(back_populates="portfolio_sections")
    portfolio_items: List["PortfolioItem"] = Relationship(back_populates="portfolio_section")


class PortfolioItem(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    portfolio_section_id: uuid.UUID = SQLField(foreign_key="portfoliosection.id")
    title: str
    description: Optional[str] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    location: Optional[str] = None
    url: Optional[str] = None
    item_type: ItemType
    order_index: Optional[int] = None
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    # QA 8: 학력 정보 필터링을 위한 전용 필드 추가
    major: Optional[str] = None
    university: Optional[str] = None

    portfolio_section: PortfolioSection = Relationship(back_populates="portfolio_items")
    media: List["PortfolioItemMedia"] = Relationship(back_populates="portfolio_item")


class PortfolioItemMedia(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    portfolio_item_id: uuid.UUID = SQLField(foreign_key="portfolioitem.id")
    media_type: MediaType
    url: str
    file_name: Optional[str] = None
    description: Optional[str] = None
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    portfolio_item: PortfolioItem = Relationship(back_populates="media")


class Skill(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    name: str = SQLField(unique=True, index=True)
    category: Optional[str] = None
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    student_skills: List["StudentSkill"] = Relationship(back_populates="skill")


class StudentSkill(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    student_profile_id: uuid.UUID = SQLField(foreign_key="studentprofile.id")
    skill_id: uuid.UUID = SQLField(foreign_key="skill.id")
    proficiency_level: ProficiencyLevel
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    student_profile: StudentProfile = Relationship(back_populates="student_skills")
    skill: Skill = Relationship(back_populates="student_skills")


class AccessGrant(SQLModel, table=True):
    id: Optional[uuid.UUID] = SQLField(default_factory=uuid.uuid4, primary_key=True)
    student_profile_id: uuid.UUID = SQLField(foreign_key="studentprofile.id")
    recruiter_profile_id: uuid.UUID = SQLField(foreign_key="recruiterprofile.id")
    granted_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    revoked_at: Optional[datetime] = None
    status: AccessStatus = AccessStatus.ACTIVE
    created_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)
    updated_at: datetime = SQLField(default_factory=datetime.utcnow, nullable=False)

    student_profile: StudentProfile = Relationship(back_populates="access_grants_given")
    recruiter_profile: RecruiterProfile = Relationship(back_populates="access_grants_received")


# --- Pydantic Schemas (Request/Response) ---
class Token(BaseModel):
    # QA 1: 명세서 불일치 수정 - user_id와 user_type 포함
    access_token: str
    token_type: str = "bearer"
    user_id: uuid.UUID
    user_type: UserType


class TokenData(BaseModel):
    user_id: Optional[uuid.UUID] = None
    user_type: Optional[UserType] = None


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    user_type: UserType


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    # QA 2: 명세서 불일치 수정 - created_at, updated_at 추가, profile_id는 Optional
    id: uuid.UUID
    email: EmailStr
    user_type: UserType
    profile_id: Optional[uuid.UUID] = None
    created_at: datetime
    updated_at: datetime


class StudentProfileBase(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    phone_number: Optional[str] = None
    bio: Optional[str] = None
    profile_picture_url: Optional[str] = None
    public_portfolio_url: Optional[str] = None
    visibility: Optional[Visibility] = Visibility.PUBLIC


class StudentProfileCreate(StudentProfileBase):
    pass


class StudentProfileUpdate(StudentProfileBase):
    pass


class StudentProfileResponse(StudentProfileBase):
    id: uuid.UUID
    user_id: uuid.UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class RecruiterProfileBase(BaseModel):
    company_name: Optional[str] = None
    department: Optional[str] = None
    contact_person: Optional[str] = None
    company_logo_url: Optional[str] = None


class RecruiterProfileCreate(RecruiterProfileBase):
    pass


class RecruiterProfileUpdate(RecruiterProfileBase):
    pass


class RecruiterProfileResponse(RecruiterProfileBase):
    id: uuid.UUID
    user_id: uuid.UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class PortfolioSectionBase(BaseModel):
    title: str
    order_index: int
    section_type: SectionType


class PortfolioSectionCreate(PortfolioSectionBase):
    pass


class PortfolioSectionUpdate(PortfolioSectionBase):
    title: Optional[str] = None
    order_index: Optional[int] = None
    section_type: Optional[SectionType] = None


class PortfolioSectionResponse(PortfolioSectionBase):
    id: uuid.UUID
    student_profile_id: uuid.UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class PortfolioItemBase(BaseModel):
    title: str
    description: Optional[str] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    location: Optional[str] = None
    url: Optional[str] = None
    item_type: ItemType
    order_index: Optional[int] = None
    # QA 8: major 및 university 필드 추가
    major: Optional[str] = None
    university: Optional[str] = None


class PortfolioItemCreate(PortfolioItemBase):
    pass


class PortfolioItemUpdate(PortfolioItemBase):
    title: Optional[str] = None
    item_type: Optional[ItemType] = None


class PortfolioItemMediaBase(BaseModel):
    media_type: MediaType
    url: str
    file_name: Optional[str] = None
    description: Optional[str] = None


class PortfolioItemMediaResponse(PortfolioItemMediaBase):
    id: uuid.UUID
    portfolio_item_id: uuid.UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class PortfolioItemResponse(PortfolioItemBase):
    id: uuid.UUID
    portfolio_section_id: uuid.UUID
    created_at: datetime
    updated_at: datetime
    media: List[PortfolioItemMediaResponse] = []

    class Config:
        from_attributes = True


class SkillBase(BaseModel):
    name: str
    category: Optional[str] = None

class SkillCreate(SkillBase):
    pass


class SkillResponse(SkillBase):
    id: uuid.UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class StudentSkillBase(BaseModel):
    skill_id: uuid.UUID
    proficiency_level: ProficiencyLevel


class StudentSkillCreate(StudentSkillBase):
    pass


class StudentSkillUpdate(BaseModel):
    proficiency_level: ProficiencyLevel


class StudentSkillResponse(BaseModel):
    id: uuid.UUID
    student_profile_id: uuid.UUID
    skill_id: uuid.UUID
    proficiency_level: ProficiencyLevel
    skill_name: str # 응답 시 스킬 이름을 포함하여 편리하게 사용
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class AccessGrantBase(BaseModel):
    recruiter_profile_id: uuid.UUID


class AccessGrantCreate(AccessGrantBase):
    pass


class AccessGrantResponse(BaseModel):
    id: uuid.UUID
    student_profile_id: uuid.UUID
    recruiter_profile_id: uuid.UUID
    granted_at: datetime
    revoked_at: Optional[datetime] = None
    status: AccessStatus
    company_name: Optional[str] = None # 응답 시 회사 이름을 포함하여 편리하게 사용
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class GrantedPortfolioResponse(BaseModel):
    student_profile_id: uuid.UUID
    first_name: Optional[str]
    last_name: Optional[str]
    public_portfolio_url: Optional[str]
    granted_at: datetime
    status: AccessStatus

    class Config:
        from_attributes = True


class SearchStudentResponse(BaseModel):
    id: uuid.UUID
    first_name: Optional[str]
    last_name: Optional[str]
    bio: Optional[str]
    public_portfolio_url: Optional[str]
    skills: List[str] = []
    education: List[PortfolioItemResponse] = []

    class Config:
        from_attributes = True


# --- Current User Dependencies (인증 및 권한 부여) ---
class CurrentUser(BaseModel):
    id: uuid.UUID
    email: EmailStr
    user_type: UserType
    profile_id: Optional[uuid.UUID] = None


async def get_current_user(
    token: str = Depends(oauth2_scheme), session: Session = Depends(get_session)
) -> CurrentUser:
    """JWT 토큰에서 현재 사용자 정보를 추출하고 반환합니다."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        user_type: str = payload.get("user_type")
        if user_id is None or user_type is None:
            raise credentials_exception
        token_data = TokenData(user_id=uuid.UUID(user_id), user_type=UserType(user_type))
    except JWTError:
        raise credentials_exception

    user = session.get(User, token_data.user_id)
    if user is None:
        raise credentials_exception

    profile_id = None
    if user.user_type == UserType.STUDENT:
        student_profile = session.exec(select(StudentProfile).where(StudentProfile.user_id == user.id)).first()
        if student_profile:
            profile_id = student_profile.id
    elif user.user_type == UserType.RECRUITER:
        recruiter_profile = session.exec(select(RecruiterProfile).where(RecruiterProfile.user_id == user.id)).first()
        if recruiter_profile:
            profile_id = recruiter_profile.id

    return CurrentUser(
        id=user.id, email=user.email, user_type=user.user_type, profile_id=profile_id
    )


def get_current_active_user(current_user: CurrentUser = Depends(get_current_user)):
    """활성 사용자(로그인된 모든 사용자)를 반환합니다."""
    return current_user


def get_current_active_student(current_user: CurrentUser = Depends(get_current_user)):
    """현재 사용자가 학생이며 프로필이 있는지 확인합니다."""
    if current_user.user_type != UserType.STUDENT:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Not a student user"
        )
    if not current_user.profile_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found"
        )
    return current_user


def get_current_active_recruiter(current_user: CurrentUser = Depends(get_current_user)):
    """현재 사용자가 기관/기업 회원이며 프로필이 있는지 확인합니다."""
    if current_user.user_type != UserType.RECRUITER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Not a recruiter user"
        )
    if not current_user.profile_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recruiter profile not found"
        )
    return current_user


def get_current_active_admin(current_user: CurrentUser = Depends(get_current_user)):
    """현재 사용자가 관리자인지 확인합니다."""
    if current_user.user_type != UserType.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Not an admin user"
        )
    return current_user


# --- File Upload Utility (QA 9) ---
async def save_upload_file(upload_file: UploadFile) -> str:
    """
    업로드된 파일을 저장하고 저장된 파일의 URL 경로를 반환합니다.
    파일 크기 및 확장자 유효성 검사를 포함합니다.
    """
    # 파일 크기 검증
    if upload_file.size > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File size exceeds {MAX_FILE_SIZE_MB}MB limit.",
        )

    # 파일 확장자 검증
    file_extension = Path(upload_file.filename).suffix.lower()
    if file_extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File type {file_extension} not allowed. Allowed types: {', '.join(ALLOWED_EXTENSIONS)}",
        )

    # 고유한 파일 이름 생성 (UUID 사용)
    unique_filename = f"{uuid.uuid4()}{file_extension}"
    file_path = UPLOAD_DIR / unique_filename
    try:
        # 파일을 로컬 디렉토리에 저장 (실제 서비스에서는 AWS S3 등 클라우드 스토리지 사용 권장)
        with open(file_path, "wb") as buffer:
            while contents := await upload_file.read(1024 * 1024):  # 1MB 청크로 읽기
                buffer.write(contents)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not save file: {e}",
        )
    return f"/uploads/{unique_filename}"  # API를 통해 접근 가능한 URL 경로 반환


def delete_upload_file(file_url: str):
    """
    지정된 URL 경로에 해당하는 파일을 로컬 스토리지에서 삭제합니다.
    """
    if file_url.startswith("/uploads/"):
        filename = file_url.replace("/uploads/", "")
        file_path = UPLOAD_DIR / filename
        if file_path.exists():
            file_path.unlink()  # 파일 삭제
            return True
    return False


# --- FastAPI App Initialization ---
app = FastAPI(
    title="Portfolio Management System API",
    description="API for managing student portfolios and recruiter access.",
    version="1.0.0",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    openapi_url="/api/v1/openapi.json",
)


@app.on_event("startup")
def on_startup():
    """애플리케이션 시작 시 데이터베이스 테이블을 생성합니다."""
    create_db_and_tables()


# 업로드된 파일을 제공하는 엔드포인트 (QA 9)
@app.get("/uploads/{filename}")
async def serve_uploaded_file(filename: str):
    """업로드된 파일을 직접 제공합니다."""
    file_path = UPLOAD_DIR / filename
    if not file_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    return FileResponse(file_path)


# --- API Endpoints ---

# --- 인증 (Authentication) ---
@app.post("/api/v1/auth/register", response_model=Token, status_code=status.HTTP_201_CREATED)
async def register_user(user_in: UserCreate, session: Session = Depends(get_session)):
    """새로운 사용자를 등록하고 JWT 토큰을 반환합니다."""
    hashed_password = get_password_hash(user_in.password)
    user = User(
        email=user_in.email, password_hash=hashed_password, user_type=user_in.user_type
    )
    try:
        session.add(user)
        session.commit()
        session.refresh(user)
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Email already registered"
        )

    # 사용자 유형에 따라 프로필 생성
    profile_id = None
    if user.user_type == UserType.STUDENT:
        student_profile = StudentProfile(user_id=user.id)
        session.add(student_profile)
        session.commit()
        session.refresh(student_profile)
        profile_id = student_profile.id
    elif user.user_type == UserType.RECRUITER:
        recruiter_profile = RecruiterProfile(user_id=user.id)
        session.add(recruiter_profile)
        session.commit()
        session.refresh(recruiter_profile)
        profile_id = recruiter_profile.id

    access_token = create_access_token(
        data={"sub": str(user.id), "user_type": user.user_type.value}
    )
    return Token(
        access_token=access_token,
        token_type="bearer",
        user_id=user.id,
        user_type=user.user_type,
    )


@app.post("/api/v1/auth/login", response_model=Token)
async def login_for_access_token(
    user_in: UserLogin, session: Session = Depends(get_session)
):
    """사용자 로그인 및 JWT 토큰을 반환합니다."""
    user = session.exec(select(User).where(User.email == user_in.email)).first()
    if not user or not verify_password(user_in.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(
        data={"sub": str(user.id), "user_type": user.user_type.value}
    )
    return Token(
        access_token=access_token,
        token_type="bearer",
        user_id=user.id,
        user_type=user.user_type,
    )


@app.get("/api/v1/auth/me", response_model=UserResponse)
async def read_users_me(
    current_user: CurrentUser = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """현재 로그인된 사용자 정보를 조회합니다."""
    user = session.get(User, current_user.id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    profile_id = None
    if user.user_type == UserType.STUDENT:
        student_profile = session.exec(
            select(StudentProfile).where(StudentProfile.user_id == user.id)
        ).first()
        if student_profile:
            profile_id = student_profile.id
    elif user.user_type == UserType.RECRUITER:
        recruiter_profile = session.exec(
            select(RecruiterProfile).where(RecruiterProfile.user_id == user.id)
        ).first()
        if recruiter_profile:
            profile_id = recruiter_profile.id

    return UserResponse(
        id=user.id,
        email=user.email,
        user_type=user.user_type,
        profile_id=profile_id,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


# --- 학생 프로필 (Student Profile) ---
@app.get("/api/v1/students/{studentId}", response_model=StudentProfileResponse)
async def get_student_profile(
    studentId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: Optional[CurrentUser] = Depends(get_current_user), # 공개 프로필은 토큰 없이도 접근 가능
):
    """학생 프로필을 조회합니다. 공개 범위에 따라 접근이 제한될 수 있습니다."""
    student_profile = session.get(StudentProfile, studentId)
    if not student_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found")

    # 프로필 공개 범위에 따른 접근 제어
    if student_profile.visibility == Visibility.PRIVATE:
        if not current_user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required to view private profile")
        
        # 본인 또는 접근 권한이 있는 기관/기업만 접근 가능
        is_owner = (current_user.user_type == UserType.STUDENT and current_user.profile_id == studentId)
        has_grant = False
        if current_user.user_type == UserType.RECRUITER and current_user.profile_id:
            recruiter_profile = session.get(RecruiterProfile, current_user.profile_id)
            if recruiter_profile:
                access_grant = session.exec(
                    select(AccessGrant)
                    .where(AccessGrant.student_profile_id == studentId)
                    .where(AccessGrant.recruiter_profile_id == recruiter_profile.id)
                    .where(AccessGrant.status == AccessStatus.ACTIVE)
                ).first()
                if access_grant:
                    has_grant = True
        
        if not (is_owner or has_grant):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to private profile")
    
    return student_profile


@app.put("/api/v1/students/{studentId}", response_model=StudentProfileResponse)
async def update_student_profile(
    studentId: uuid.UUID,
    profile_in: StudentProfileUpdate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생 프로필 정보를 업데이트합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to update this profile")

    student_profile = session.get(StudentProfile, studentId)
    if not student_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found")

    profile_data = profile_in.model_dump(exclude_unset=True)
    for key, value in profile_data.items():
        setattr(student_profile, key, value)
    student_profile.updated_at = datetime.utcnow()

    session.add(student_profile)
    session.commit()
    session.refresh(student_profile)
    return student_profile


# --- 기관/기업 프로필 (Recruiter Profile) ---
# QA 5: 보안 취약점 수정 - 인증된 사용자만 접근 가능하도록 변경
@app.get("/api/v1/recruiters/{recruiterId}", response_model=RecruiterProfileResponse)
async def get_recruiter_profile(
    recruiterId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_user), # 모든 인증된 사용자가 조회 가능
):
    """기관/기업 프로필을 조회합니다."""
    recruiter_profile = session.get(RecruiterProfile, recruiterId)
    if not recruiter_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recruiter profile not found")
    return recruiter_profile


@app.put("/api/v1/recruiters/{recruiterId}", response_model=RecruiterProfileResponse)
async def update_recruiter_profile(
    recruiterId: uuid.UUID,
    profile_in: RecruiterProfileUpdate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_recruiter), # 기관/기업 본인만
):
    """기관/기업 프로필 정보를 업데이트합니다."""
    if current_user.profile_id != recruiterId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to update this profile")

    recruiter_profile = session.get(RecruiterProfile, recruiterId)
    if not recruiter_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recruiter profile not found")

    profile_data = profile_in.model_dump(exclude_unset=True)
    for key, value in profile_data.items():
        setattr(recruiter_profile, key, value)
    recruiter_profile.updated_at = datetime.utcnow()

    session.add(recruiter_profile)
    session.commit()
    session.refresh(recruiter_profile)
    return recruiter_profile


# QA 6: 핵심 기능 누락 수정 - 학생이 접근 권한을 부여할 기관/기업 목록 조회 API
@app.get("/api/v1/recruiters", response_model=List[RecruiterProfileResponse])
async def get_all_recruiters(
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생만 이 목록을 조회할 수 있음
    q: Optional[str] = Query(None, description="Search by company name or contact person"),
    limit: int = Query(10, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """학생이 포트폴리오 접근 권한을 부여할 수 있는 기관/기업 목록을 조회합니다."""
    query = select(RecruiterProfile)
    if q:
        query = query.where(
            (RecruiterProfile.company_name.ilike(f"%{q}%")) |
            (RecruiterProfile.contact_person.ilike(f"%{q}%"))
        )
    
    recruiters = session.exec(query.offset(offset).limit(limit)).all()
    return recruiters


# --- 포트폴리오 섹션 (Portfolio Sections - 학생 전용) ---
@app.get("/api/v1/students/{studentId}/portfolio/sections", response_model=List[PortfolioSectionResponse])
async def get_portfolio_sections(
    studentId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_user),
):
    """학생의 포트폴리오 섹션 목록을 조회합니다. 프로필 공개 범위에 따라 접근이 제한될 수 있습니다."""
    student_profile = session.get(StudentProfile, studentId)
    if not student_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found")

    # 접근 제어 (프로필 조회와 동일)
    if student_profile.visibility == Visibility.PRIVATE:
        if not current_user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required to view private portfolio sections")
        
        is_owner = (current_user.user_type == UserType.STUDENT and current_user.profile_id == studentId)
        has_grant = False
        if current_user.user_type == UserType.RECRUITER and current_user.profile_id:
            recruiter_profile = session.get(RecruiterProfile, current_user.profile_id)
            if recruiter_profile:
                access_grant = session.exec(
                    select(AccessGrant)
                    .where(AccessGrant.student_profile_id == studentId)
                    .where(AccessGrant.recruiter_profile_id == recruiter_profile.id)
                    .where(AccessGrant.status == AccessStatus.ACTIVE)
                ).first()
                if access_grant:
                    has_grant = True
        
        if not (is_owner or has_grant):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to private portfolio sections")
    
    sections = session.exec(
        select(PortfolioSection)
        .where(PortfolioSection.student_profile_id == studentId)
        .order_by(PortfolioSection.order_index)
    ).all()
    return sections


@app.post("/api/v1/students/{studentId}/portfolio/sections", response_model=PortfolioSectionResponse, status_code=status.HTTP_201_CREATED)
async def create_portfolio_section(
    studentId: uuid.UUID,
    section_in: PortfolioSectionCreate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """새로운 포트폴리오 섹션을 생성합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to add sections to this portfolio")

    section = PortfolioSection(student_profile_id=studentId, **section_in.model_dump())
    session.add(section)
    session.commit()
    session.refresh(section)
    return section


@app.put("/api/v1/students/{studentId}/portfolio/sections/{sectionId}", response_model=PortfolioSectionResponse)
async def update_portfolio_section(
    studentId: uuid.UUID,
    sectionId: uuid.UUID,
    section_in: PortfolioSectionUpdate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 섹션 정보를 업데이트합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to update this portfolio section")

    section = session.get(PortfolioSection, sectionId)
    if not section or section.student_profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio section not found")

    section_data = section_in.model_dump(exclude_unset=True)
    for key, value in section_data.items():
        setattr(section, key, value)
    section.updated_at = datetime.utcnow()

    session.add(section)
    session.commit()
    session.refresh(section)
    return section


@app.delete("/api/v1/students/{studentId}/portfolio/sections/{sectionId}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_portfolio_section(
    studentId: uuid.UUID,
    sectionId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 섹션을 삭제합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this portfolio section")

    section = session.get(PortfolioSection, sectionId)
    if not section or section.student_profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio section not found")

    session.delete(section)
    session.commit()
    return


# --- 포트폴리오 항목 (Portfolio Items - 학생 전용) ---
@app.post("/api/v1/students/{studentId}/portfolio/sections/{sectionId}/items", response_model=PortfolioItemResponse, status_code=status.HTTP_201_CREATED)
async def create_portfolio_item(
    studentId: uuid.UUID,
    sectionId: uuid.UUID,
    item_in: PortfolioItemCreate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 항목을 생성합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to add items to this portfolio")

    section = session.get(PortfolioSection, sectionId)
    if not section or section.student_profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio section not found")

    item = PortfolioItem(portfolio_section_id=sectionId, **item_in.model_dump())
    session.add(item)
    session.commit()
    session.refresh(item)
    return item


@app.put("/api/v1/students/{studentId}/portfolio/sections/{sectionId}/items/{itemId}", response_model=PortfolioItemResponse)
async def update_portfolio_item(
    studentId: uuid.UUID,
    sectionId: uuid.UUID,
    itemId: uuid.UUID,
    item_in: PortfolioItemUpdate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 항목 정보를 업데이트합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to update this portfolio item")

    item = session.exec(
        select(PortfolioItem)
        .where(PortfolioItem.id == itemId)
        .where(PortfolioItem.portfolio_section_id == sectionId)
    ).first()

    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio item not found")

    section = session.get(PortfolioSection, sectionId)
    if not section or section.student_profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Portfolio item does not belong to this student or section")

    item_data = item_in.model_dump(exclude_unset=True)
    for key, value in item_data.items():
        setattr(item, key, value)
    item.updated_at = datetime.utcnow()

    session.add(item)
    session.commit()
    session.refresh(item)
    return item


@app.delete("/api/v1/students/{studentId}/portfolio/sections/{sectionId}/items/{itemId}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_portfolio_item(
    studentId: uuid.UUID,
    sectionId: uuid.UUID,
    itemId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 항목을 삭제합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this portfolio item")

    item = session.exec(
        select(PortfolioItem)
        .where(PortfolioItem.id == itemId)
        .where(PortfolioItem.portfolio_section_id == sectionId)
    ).first()

    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio item not found")

    section = session.get(PortfolioSection, sectionId)
    if not section or section.student_profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Portfolio item does not belong to this student or section")

    # 연결된 미디어 파일들을 스토리지에서 삭제 (QA 9)
    for media_item in item.media:
        delete_upload_file(media_item.url)

    session.delete(item)
    session.commit()
    return


# --- 포트폴리오 미디어 (Portfolio Media - 학생 전용) ---
# QA 3: 명세서 누락 수정 - 포트폴리오 미디어 조회 API 추가
@app.get("/api/v1/portfolio-items/{itemId}/media", response_model=List[PortfolioItemMediaResponse])
async def get_portfolio_item_media(
    itemId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_user),
):
    """특정 포트폴리오 항목에 연결된 미디어 목록을 조회합니다."""
    item = session.exec(
        select(PortfolioItem).where(PortfolioItem.id == itemId)
    ).first()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio item not found")

    section = session.get(PortfolioSection, item.portfolio_section_id)
    if not section:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio section not found for item")

    student_profile = session.get(StudentProfile, section.student_profile_id)
    if not student_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found for section")

    # 접근 제어 (프로필 조회와 동일)
    if student_profile.visibility == Visibility.PRIVATE:
        if not current_user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required to view private portfolio media")
        
        is_owner = (current_user.user_type == UserType.STUDENT and current_user.profile_id == student_profile.id)
        has_grant = False
        if current_user.user_type == UserType.RECRUITER and current_user.profile_id:
            recruiter_profile = session.get(RecruiterProfile, current_user.profile_id)
            if recruiter_profile:
                access_grant = session.exec(
                    select(AccessGrant)
                    .where(AccessGrant.student_profile_id == student_profile.id)
                    .where(AccessGrant.recruiter_profile_id == recruiter_profile.id)
                    .where(AccessGrant.status == AccessStatus.ACTIVE)
                ).first()
                if access_grant:
                    has_grant = True
        
        if not (is_owner or has_grant):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to private portfolio media")

    media = session.exec(
        select(PortfolioItemMedia).where(PortfolioItemMedia.portfolio_item_id == itemId)
    ).all()
    return media


@app.post("/api/v1/portfolio-items/{itemId}/media", response_model=PortfolioItemMediaResponse, status_code=status.HTTP_201_CREATED)
async def add_portfolio_item_media(
    itemId: uuid.UUID,
    media_type: MediaType = Form(...),
    description: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    video_link: Optional[str] = Form(None),
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 항목에 미디어를 추가합니다 (파일 업로드 또는 비디오 링크)."""
    item = session.exec(
        select(PortfolioItem).where(PortfolioItem.id == itemId)
    ).first()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio item not found")

    section = session.get(PortfolioSection, item.portfolio_section_id)
    if not section or current_user.profile_id != section.student_profile_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to add media to this portfolio item")

    media_url = None
    file_name = None

    if media_type == MediaType.VIDEO_LINK:
        if not video_link:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Video link is required for VIDEO_LINK media type")
        media_url = video_link
    elif media_type in [MediaType.IMAGE, MediaType.FILE]:
        if not file:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File is required for IMAGE or FILE media type")
        media_url = await save_upload_file(file) # QA 9: 개선된 파일 업로드 유틸리티 사용
        file_name = file.filename
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid media type")

    media_item = PortfolioItemMedia(
        portfolio_item_id=itemId,
        media_type=media_type,
        url=media_url,
        file_name=file_name,
        description=description,
    )
    session.add(media_item)
    session.commit()
    session.refresh(media_item)
    return media_item


@app.delete("/api/v1/portfolio-items/{itemId}/media/{mediaId}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_portfolio_item_media(
    itemId: uuid.UUID,
    mediaId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """포트폴리오 항목에서 미디어를 삭제합니다."""
    media_item = session.exec(
        select(PortfolioItemMedia)
        .where(PortfolioItemMedia.id == mediaId)
        .where(PortfolioItemMedia.portfolio_item_id == itemId)
    ).first()

    if not media_item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portfolio media not found")

    item = session.get(PortfolioItem, itemId)
    section = session.get(PortfolioSection, item.portfolio_section_id)
    if not section or current_user.profile_id != section.student_profile_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete media from this portfolio item")

    # QA 9: 로컬에 저장된 파일인 경우 스토리지에서 삭제
    if media_item.media_type in [MediaType.IMAGE, MediaType.FILE]:
        delete_upload_file(media_item.url)

    session.delete(media_item)
    session.commit()
    return


# --- 기술 스택 (Skills) ---
@app.get("/api/v1/skills", response_model=List[SkillResponse])
async def get_all_skills(session: Session = Depends(get_session)):
    """모든 기술 목록을 조회합니다."""
    skills = session.exec(select(Skill)).all()
    return skills


# QA 4: 명세서 누락 수정 - 기술 생성 API (관리자 전용)
@app.post("/api/v1/skills", response_model=SkillResponse, status_code=status.HTTP_201_CREATED)
async def create_skill(
    skill_in: SkillCreate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_admin), # 관리자만
):
    """새로운 기술을 생성합니다."""
    skill = Skill(**skill_in.model_dump())
    try:
        session.add(skill)
        session.commit()
        session.refresh(skill)
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Skill with this name already exists"
        )
    return skill


@app.get("/api/v1/students/{studentId}/skills", response_model=List[StudentSkillResponse])
async def get_student_skills(
    studentId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_user),
):
    """학생의 기술 스택 목록을 조회합니다. 프로필 공개 범위에 따라 접근이 제한될 수 있습니다."""
    student_profile = session.get(StudentProfile, studentId)
    if not student_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student profile not found")

    # 접근 제어 (프로필 조회와 동일)
    if student_profile.visibility == Visibility.PRIVATE:
        if not current_user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required to view private skills")
        
        is_owner = (current_user.user_type == UserType.STUDENT and current_user.profile_id == studentId)
        has_grant = False
        if current_user.user_type == UserType.RECRUITER and current_user.profile_id:
            recruiter_profile = session.get(RecruiterProfile, current_user.profile_id)
            if recruiter_profile:
                access_grant = session.exec(
                    select(AccessGrant)
                    .where(AccessGrant.student_profile_id == studentId)
                    .where(AccessGrant.recruiter_profile_id == recruiter_profile.id)
                    .where(AccessGrant.status == AccessStatus.ACTIVE)
                ).first()
                if access_grant:
                    has_grant = True
        
        if not (is_owner or has_grant):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to private skills")

    student_skills = session.exec(
        select(StudentSkill, Skill.name)
        .join(Skill)
        .where(StudentSkill.student_profile_id == studentId)
    ).all()
    
    return [
        StudentSkillResponse(
            id=ss.id,
            student_profile_id=ss.student_profile_id,
            skill_id=ss.skill_id,
            proficiency_level=ss.proficiency_level,
            skill_name=skill_name,
            created_at=ss.created_at,
            updated_at=ss.updated_at,
        )
        for ss, skill_name in student_skills
    ]


@app.post("/api/v1/students/{studentId}/skills", response_model=StudentSkillResponse, status_code=status.HTTP_201_CREATED)
async def add_student_skill(
    studentId: uuid.UUID,
    student_skill_in: StudentSkillCreate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생의 기술 스택에 새로운 기술을 추가합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to add skills to this student profile")

    skill = session.get(Skill, student_skill_in.skill_id)
    if not skill:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Skill not found")

    existing_student_skill = session.exec(
        select(StudentSkill)
        .where(StudentSkill.student_profile_id == studentId)
        .where(StudentSkill.skill_id == student_skill_in.skill_id)
    ).first()
    if existing_student_skill:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Student already has this skill")

    student_skill = StudentSkill(student_profile_id=studentId, **student_skill_in.model_dump())
    session.add(student_skill)
    session.commit()
    session.refresh(student_skill)
    
    return StudentSkillResponse(
        id=student_skill.id,
        student_profile_id=student_skill.student_profile_id,
        skill_id=student_skill.skill_id,
        proficiency_level=student_skill.proficiency_level,
        skill_name=skill.name,
        created_at=student_skill.created_at,
        updated_at=student_skill.updated_at,
    )


@app.put("/api/v1/students/{studentId}/skills/{studentSkillId}", response_model=StudentSkillResponse)
async def update_student_skill(
    studentId: uuid.UUID,
    studentSkillId: uuid.UUID,
    student_skill_in: StudentSkillUpdate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생의 특정 기술 스택 정보를 업데이트합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to update this student skill")

    student_skill = session.exec(
        select(StudentSkill)
        .where(StudentSkill.id == studentSkillId)
        .where(StudentSkill.student_profile_id == studentId)
    ).first()

    if not student_skill:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student skill not found")

    student_skill.proficiency_level = student_skill_in.proficiency_level
    student_skill.updated_at = datetime.utcnow()

    session.add(student_skill)
    session.commit()
    session.refresh(student_skill)

    skill = session.get(Skill, student_skill.skill_id)
    return StudentSkillResponse(
        id=student_skill.id,
        student_profile_id=student_skill.student_profile_id,
        skill_id=student_skill.skill_id,
        proficiency_level=student_skill.proficiency_level,
        skill_name=skill.name if skill else "Unknown",
        created_at=student_skill.created_at,
        updated_at=student_skill.updated_at,
    )


@app.delete("/api/v1/students/{studentId}/skills/{studentSkillId}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_student_skill(
    studentId: uuid.UUID,
    studentSkillId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생의 특정 기술 스택을 삭제합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this student skill")

    student_skill = session.exec(
        select(StudentSkill)
        .where(StudentSkill.id == studentSkillId)
        .where(StudentSkill.student_profile_id == studentId)
    ).first()

    if not student_skill:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student skill not found")

    session.delete(student_skill)
    session.commit()
    return


# --- 접근 권한 (Access Control) ---
@app.get("/api/v1/students/{studentId}/access-grants", response_model=List[AccessGrantResponse])
async def get_student_access_grants(
    studentId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생이 부여한 포트폴리오 접근 권한 목록을 조회합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to view these access grants")

    grants = session.exec(
        select(AccessGrant, RecruiterProfile.company_name)
        .join(RecruiterProfile)
        .where(AccessGrant.student_profile_id == studentId)
    ).all()

    return [
        AccessGrantResponse(
            id=g.id,
            student_profile_id=g.student_profile_id,
            recruiter_profile_id=g.recruiter_profile_id,
            granted_at=g.granted_at,
            revoked_at=g.revoked_at,
            status=g.status,
            company_name=company_name,
            created_at=g.created_at,
            updated_at=g.updated_at,
        )
        for g, company_name in grants
    ]


@app.post("/api/v1/students/{studentId}/access-grants", response_model=AccessGrantResponse, status_code=status.HTTP_201_CREATED)
async def grant_portfolio_access(
    studentId: uuid.UUID,
    grant_in: AccessGrantCreate,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생이 특정 기관/기업에 포트폴리오 열람 권한을 부여합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to grant access for this student profile")

    recruiter_profile = session.get(RecruiterProfile, grant_in.recruiter_profile_id)
    if not recruiter_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recruiter profile not found")

    existing_grant = session.exec(
        select(AccessGrant)
        .where(AccessGrant.student_profile_id == studentId)
        .where(AccessGrant.recruiter_profile_id == grant_in.recruiter_profile_id)
        .where(AccessGrant.status == AccessStatus.ACTIVE)
    ).first()

    if existing_grant:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Access already granted to this recruiter")

    grant = AccessGrant(
        student_profile_id=studentId,
        recruiter_profile_id=grant_in.recruiter_profile_id,
        status=AccessStatus.ACTIVE,
    )
    session.add(grant)
    session.commit()
    session.refresh(grant)

    return AccessGrantResponse(
        id=grant.id,
        student_profile_id=grant.student_profile_id,
        recruiter_profile_id=grant.recruiter_profile_id,
        granted_at=grant.granted_at,
        revoked_at=grant.revoked_at,
        status=grant.status,
        company_name=recruiter_profile.company_name,
        created_at=grant.created_at,
        updated_at=grant.updated_at,
    )


@app.delete("/api/v1/students/{studentId}/access-grants/{grantId}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_portfolio_access(
    studentId: uuid.UUID,
    grantId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_student), # 학생 본인만
):
    """학생이 특정 기관/기업에 부여한 포트폴리오 접근 권한을 회수합니다."""
    if current_user.profile_id != studentId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to revoke access for this student profile")

    grant = session.exec(
        select(AccessGrant)
        .where(AccessGrant.id == grantId)
        .where(AccessGrant.student_profile_id == studentId)
        .where(AccessGrant.status == AccessStatus.ACTIVE)
    ).first()

    if not grant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active access grant not found")

    grant.status = AccessStatus.REVOKED
    grant.revoked_at = datetime.utcnow()
    grant.updated_at = datetime.utcnow()
    session.add(grant)
    session.commit()
    return


@app.get("/api/v1/recruiters/{recruiterId}/granted-portfolios", response_model=List[GrantedPortfolioResponse])
async def get_granted_portfolios(
    recruiterId: uuid.UUID,
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_recruiter), # 기관/기업 본인만
):
    """기관/기업이 접근 가능한 학생 포트폴리오 목록을 조회합니다."""
    if current_user.profile_id != recruiterId:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to view portfolios for this recruiter profile")

    granted_portfolios = session.exec(
        select(AccessGrant, StudentProfile)
        .join(StudentProfile)
        .where(AccessGrant.recruiter_profile_id == recruiterId)
        .where(AccessGrant.status == AccessStatus.ACTIVE)
    ).all()

    return [
        GrantedPortfolioResponse(
            student_profile_id=sp.id,
            first_name=sp.first_name,
            last_name=sp.last_name,
            public_portfolio_url=sp.public_portfolio_url,
            granted_at=ag.granted_at,
            status=ag.status,
        )
        for ag, sp in granted_portfolios
    ]


# --- 검색 및 탐색 (Search & Discovery - 기관/기업 전용) ---
@app.get("/api/v1/search/students", response_model=List[SearchStudentResponse])
async def search_students(
    session: Session = Depends(get_session),
    current_user: CurrentUser = Depends(get_current_active_recruiter), # 기관/기업만
    q: Optional[str] = Query(None, description="Keyword search across names, bio, project titles, descriptions"),
    skill: Optional[str] = Query(None, description="Filter by skill name"),
    major: Optional[str] = Query(None, description="Filter by major in education entries"), # QA 8
    university: Optional[str] = Query(None, description="Filter by university in education entries"), # QA 8
    limit: int = Query(10, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """기관/기업이 학생 포트폴리오를 검색합니다."""
    recruiter_profile_id = current_user.profile_id
    
    # 기본 쿼리: 공개된 학생 프로필 또는 현재 기관/기업에 접근 권한이 부여된 프로필
    query = select(StudentProfile).options(
        selectinload(StudentProfile.student_skills).selectinload(StudentSkill.skill),
        selectinload(StudentProfile.portfolio_sections).selectinload(PortfolioSection.portfolio_items).selectinload(PortfolioItem.media)
    )

    # 공개 프로필 또는 접근 권한이 부여된 프로필 필터링
    query = query.where(
        (StudentProfile.visibility == Visibility.PUBLIC) |
        (
            select(AccessGrant.id)
            .where(AccessGrant.student_profile_id == StudentProfile.id)
            .where(AccessGrant.recruiter_profile_id == recruiter_profile_id)
            .where(AccessGrant.status == AccessStatus.ACTIVE)
            .exists()
        )
    )

    if q:
        # 이름, 자기소개, 포트폴리오 항목 제목/설명에서 키워드 검색
        query = query.where(
            (StudentProfile.first_name.ilike(f"%{q}%")) |
            (StudentProfile.last_name.ilike(f"%{q}%")) |
            (StudentProfile.bio.ilike(f"%{q}%")) |
            (
                select(PortfolioItem.id)
                .where(PortfolioItem.portfolio_section_id == PortfolioSection.id)
                .where(PortfolioSection.student_profile_id == StudentProfile.id)
                .where(
                    (PortfolioItem.title.ilike(f"%{q}%")) |
                    (PortfolioItem.description.ilike(f"%{q}%"))
                )
                .exists()
            )
        )

    if skill:
        # 기술 스택 이름으로 필터링
        query = query.where(
            select(StudentSkill.id)
            .where(StudentSkill.student_profile_id == StudentProfile.id)
            .where(StudentSkill.skill_id == Skill.id)
            .where(Skill.name.ilike(f"%{skill}%"))
            .exists()
        )

    # QA 8: 학력 정보 필터링 (major, university 전용 필드 사용)
    if major:
        query = query.where(
            select(PortfolioItem.id)
            .where(PortfolioItem.portfolio_section_id == PortfolioSection.id)
            .where(PortfolioSection.student_profile_id == StudentProfile.id)
            .where(PortfolioItem.item_type == ItemType.EDUCATION_ENTRY)
            .where(PortfolioItem.major.ilike(f"%{major}%"))
            .exists()
        )
    
    if university:
        query = query.where(
            select(PortfolioItem.id)
            .where(PortfolioItem.portfolio_section_id == PortfolioSection.id)
            .where(PortfolioSection.student_profile_id == StudentProfile.id)
            .where(PortfolioItem.item_type == ItemType.EDUCATION_ENTRY)
            .where(PortfolioItem.university.ilike(f"%{university}%"))
            .exists()
        )

    student_profiles = session.exec(query.offset(offset).limit(limit)).all()

    results = []
    for sp in student_profiles:
        skills_list = [ss.skill.name for ss in sp.student_skills if ss.skill]
        education_items = []
        for section in sp.portfolio_sections:
            if section.section_type == SectionType.EDUCATION:
                for item in section.portfolio_items:
                    education_items.append(PortfolioItemResponse.model_validate(item))
        
        results.append(
            SearchStudentResponse(
                id=sp.id,
                first_name=sp.first_name,
                last_name=sp.last_name,
                bio=sp.bio,
                public_portfolio_url=sp.public_portfolio_url,
                skills=skills_list,
                education=education_items,
            )
        )
    return results
