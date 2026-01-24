from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime, timedelta
import jwt
from passlib.context import CryptContext

from database import get_db, engine
import models

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Security Patrol API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = "your-secret-key-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 168

pwd_context = CryptContext(schemes=["sha256_crypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

# Pydantic schemas
class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    full_name: str
    role: str = "guard"

class User(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str

    class Config:
        from_attributes = True

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

class ObjectCreate(BaseModel):
    name: str
    address: str
    description: str = ""
    center_latitude: Optional[float] = None
    center_longitude: Optional[float] = None

class SecurityObject(BaseModel):
    id: int
    name: str
    address: str
    description: str
    center_latitude: Optional[float]
    center_longitude: Optional[float]

    class Config:
        from_attributes = True

class CheckpointCreate(BaseModel):
    object_id: int
    name: str
    description: str = ""
    latitude: float
    longitude: float
    radius: int = 30

class Checkpoint(BaseModel):
    id: int
    object_id: int
    name: str
    description: str
    latitude: float
    longitude: float
    radius: int

    class Config:
        from_attributes = True

class PatrolCreate(BaseModel):
    object_id: int
    start_latitude: Optional[float] = None
    start_longitude: Optional[float] = None
    notes: str = ""

class Patrol(BaseModel):
    id: int
    user_id: int
    object_id: int
    start_time: str
    end_time: Optional[str]
    start_latitude: Optional[float]
    start_longitude: Optional[float]
    end_latitude: Optional[float]
    end_longitude: Optional[float]
    status: str
    notes: str
    checkpoints_required: int
    checkpoints_completed: int
    total_distance: Optional[float]

    class Config:
        from_attributes = True

class GPSPointRequest(BaseModel):
    latitude: float
    longitude: float
    accuracy: float
    timestamp: str

class GPSPoint(BaseModel):
    id: int
    patrol_id: int
    latitude: float
    longitude: float
    accuracy: float
    timestamp: str

    class Config:
        from_attributes = True

class CheckpointVisitRequest(BaseModel):
    checkpoint_id: int
    latitude: float
    longitude: float

class CheckpointVisit(BaseModel):
    id: int
    patrol_id: int
    checkpoint_id: int
    visited_at: str
    actual_latitude: float
    actual_longitude: float
    distance_meters: float
    is_valid: bool

    class Config:
        from_attributes = True

class MessageResponse(BaseModel):
    message: str

# Helper functions
def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Could not validate credentials")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")
    
    user = db.query(models.User).filter(models.User.username == username).first()
    if user is None:
        raise HTTPException(status_code=401, detail="Could not validate credentials")
    return user

# Auth endpoints
@app.post("/auth/login", response_model=TokenResponse)
async def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    
    if not user or not verify_password(form_data.password, user.password_hash):  # 
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    
    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/auth/register", response_model=User)
async def register(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    
    hashed_password = get_password_hash(user.password)
    new_user = models.User(
        username=user.username,
        email=user.email,
        password_hash=hashed_password,
        full_name=user.full_name,
        role=user.role
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

@app.get("/auth/me", response_model=User)
async def get_me(current_user: models.User = Depends(get_current_user)):
    return current_user

# Objects endpoints
@app.get("/objects", response_model=List[SecurityObject])
async def get_objects(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    objects = db.query(models.SecurityObject).all()
    return objects

@app.post("/objects", response_model=SecurityObject)
async def create_object(obj: ObjectCreate, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    new_object = models.SecurityObject(**obj.dict())
    db.add(new_object)
    db.commit()
    db.refresh(new_object)
    return new_object

@app.get("/objects/{object_id}", response_model=SecurityObject)
async def get_object(object_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    obj = db.query(models.SecurityObject).filter(models.SecurityObject.id == object_id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Object not found")
    return obj

# DELETE - новий, додати після GET
@app.delete("/objects/{object_id}")
async def delete_object(
    object_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    obj = db.query(models.SecurityObject).filter(models.SecurityObject.id == object_id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Object not found")
    
    # Видалити всі геомітки цього об'єкта
    db.query(models.Checkpoint).filter(models.Checkpoint.object_id == object_id).delete()
    
    # Видалити об'єкт
    db.delete(obj)
    db.commit()
    
    return {"message": f"Object {obj.name} deleted successfully"}

# Checkpoints endpoints
@app.get("/checkpoints", response_model=List[Checkpoint])
async def get_checkpoints(object_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    checkpoints = db.query(models.Checkpoint).filter(models.Checkpoint.object_id == object_id).all()
    return checkpoints

@app.post("/checkpoints", response_model=Checkpoint)
async def create_checkpoint(checkpoint: CheckpointCreate, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    new_checkpoint = models.Checkpoint(**checkpoint.dict())
    db.add(new_checkpoint)
    db.commit()
    db.refresh(new_checkpoint)
    return new_checkpoint

# Patrols endpoints
@app.get("/patrols", response_model=List[Patrol])
async def get_patrols(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    patrols = db.query(models.Patrol).filter(models.Patrol.user_id == current_user.id).all()
    return patrols

@app.get("/patrols/active", response_model=List[Patrol])
async def get_active_patrols(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    patrols = db.query(models.Patrol).filter(models.Patrol.status == "in_progress").all()
    return patrols

@app.post("/patrols", response_model=Patrol)
async def create_patrol(patrol: PatrolCreate, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    checkpoints_count = db.query(models.Checkpoint).filter(models.Checkpoint.object_id == patrol.object_id).count()
    
    new_patrol = models.Patrol(
        user_id=current_user.id,
        object_id=patrol.object_id,
        start_time=datetime.utcnow().isoformat(),
        start_latitude=patrol.start_latitude,
        start_longitude=patrol.start_longitude,
        status="in_progress",
        notes=patrol.notes,
        checkpoints_required=checkpoints_count,
        checkpoints_completed=0
    )
    db.add(new_patrol)
    db.commit()
    db.refresh(new_patrol)
    return new_patrol

@app.get("/patrols/{patrol_id}", response_model=Patrol)
async def get_patrol(patrol_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    return patrol

@app.put("/patrols/{patrol_id}/complete", response_model=MessageResponse)
async def complete_patrol(patrol_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id, models.Patrol.user_id == current_user.id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    patrol.status = "completed"
    patrol.end_time = datetime.utcnow().isoformat()
    db.commit()
    
    return {"message": "Patrol completed successfully"}

# GPS tracking endpoints
@app.post("/patrols/{patrol_id}/gps-track", response_model=MessageResponse)
async def upload_gps_track(
    patrol_id: int,
    points: List[GPSPointRequest],
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id, models.Patrol.user_id == current_user.id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    for point in points:
        gps_point = models.GPSPoint(
            patrol_id=patrol_id,
            latitude=point.latitude,
            longitude=point.longitude,
            accuracy=point.accuracy,
            timestamp=point.timestamp
        )
        db.add(gps_point)
    
    db.commit()
    return {"message": f"Added {len(points)} GPS points"}

@app.get("/patrols/{patrol_id}/gps-track", response_model=List[GPSPoint])
async def get_gps_track(patrol_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    points = db.query(models.GPSPoint).filter(models.GPSPoint.patrol_id == patrol_id).all()
    return points

@app.get("/patrols/{patrol_id}/live-position")
async def get_live_position(patrol_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    point = db.query(models.GPSPoint).filter(models.GPSPoint.patrol_id == patrol_id).order_by(models.GPSPoint.timestamp.desc()).first()
    
    if not point:
        return None
    
    return {
        "latitude": point.latitude,
        "longitude": point.longitude,
        "accuracy": point.accuracy,
        "timestamp": point.timestamp
    }

@app.get("/patrols/{patrol_id}/live-position-detailed")
async def get_live_position_detailed(
    patrol_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    user = db.query(models.User).filter(models.User.id == patrol.user_id).first()
    
    gps = db.query(models.GPSPoint).filter(models.GPSPoint.patrol_id == patrol_id).order_by(models.GPSPoint.timestamp.desc()).first()
    
    if not gps:
        return None
    
    return {
        "latitude": gps.latitude,
        "longitude": gps.longitude,
        "accuracy": gps.accuracy,
        "timestamp": gps.timestamp,
        "username": user.username if user else "Unknown",
        "full_name": user.full_name if user else "Unknown",
        "patrol_id": patrol_id
    }

# Checkpoint visits endpoints
@app.post("/patrols/{patrol_id}/checkpoints", response_model=CheckpointVisit)
async def visit_checkpoint(
    patrol_id: int,
    visit: CheckpointVisitRequest,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id, models.Patrol.user_id == current_user.id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    checkpoint = db.query(models.Checkpoint).filter(models.Checkpoint.id == visit.checkpoint_id).first()
    if not checkpoint:
        raise HTTPException(status_code=404, detail="Checkpoint not found")
    
    from math import radians, sin, cos, sqrt, atan2
    
    lat1, lon1 = radians(visit.latitude), radians(visit.longitude)
    lat2, lon2 = radians(checkpoint.latitude), radians(checkpoint.longitude)
    
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
    c = 2 * atan2(sqrt(a), sqrt(1-a))
    distance = 6371000 * c
    
    is_valid = distance <= checkpoint.radius
    
    new_visit = models.CheckpointVisit(
        patrol_id=patrol_id,
        checkpoint_id=visit.checkpoint_id,
        visited_at=datetime.utcnow().isoformat(),
        actual_latitude=visit.latitude,
        actual_longitude=visit.longitude,
        distance_meters=distance,
        is_valid=is_valid
    )
    db.add(new_visit)
    
    if is_valid:
        existing_visit = db.query(models.CheckpointVisit).filter(
            models.CheckpointVisit.patrol_id == patrol_id,
            models.CheckpointVisit.checkpoint_id == visit.checkpoint_id,
            models.CheckpointVisit.is_valid == True
        ).first()
        
        if not existing_visit or existing_visit.id == new_visit.id:
            patrol.checkpoints_completed = db.query(models.CheckpointVisit).filter(
                models.CheckpointVisit.patrol_id == patrol_id,
                models.CheckpointVisit.is_valid == True
            ).distinct(models.CheckpointVisit.checkpoint_id).count()
    
    db.commit()
    db.refresh(new_visit)
    return new_visit

@app.get("/patrols/{patrol_id}/checkpoints", response_model=List[CheckpointVisit])
async def get_checkpoint_visits(patrol_id: int, current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    visits = db.query(models.CheckpointVisit).filter(models.CheckpointVisit.patrol_id == patrol_id).all()
    return visits

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
