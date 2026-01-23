from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from datetime import timedelta
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel
from math import radians, cos, sin, asin, sqrt

import models
import auth
from database import engine, get_db

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Security Patrol API")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

# Haversine formula
def calculate_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
    c = 2 * asin(sqrt(a))
    r = 6371000
    return c * r

# Pydantic схеми
class UserCreate(BaseModel):
    username: str
    email: str
    password: str
    full_name: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    
    class Config:
        from_attributes = True

class ObjectCreate(BaseModel):
    name: str
    address: str
    description: str = ""
    center_latitude: Optional[float] = None
    center_longitude: Optional[float] = None

class ObjectResponse(BaseModel):
    id: int
    name: str
    address: str
    description: str
    center_latitude: Optional[float] = None
    center_longitude: Optional[float] = None
    
    class Config:
        from_attributes = True

class CheckpointCreate(BaseModel):
    object_id: int
    name: str
    description: str = ""
    latitude: float
    longitude: float
    radius: int = 30
    is_required: bool = True
    order: Optional[int] = None

class CheckpointResponse(BaseModel):
    id: int
    object_id: int
    name: str
    description: str
    latitude: float
    longitude: float
    radius: int
    is_required: bool
    order: Optional[int] = None
    is_active: bool
    
    class Config:
        from_attributes = True

class PatrolCreate(BaseModel):
    object_id: int
    start_time: str
    start_latitude: Optional[float] = None
    start_longitude: Optional[float] = None
    notes: str = ""

class PatrolResponse(BaseModel):
    id: int
    user_id: int
    object_id: int
    start_time: str
    end_time: Optional[str] = None
    start_latitude: Optional[float] = None
    start_longitude: Optional[float] = None
    end_latitude: Optional[float] = None
    end_longitude: Optional[float] = None
    status: str
    notes: str
    checkpoints_required: int
    checkpoints_completed: int
    total_distance: Optional[float] = None
    
    class Config:
        from_attributes = True

class GPSPointCreate(BaseModel):
    latitude: float
    longitude: float
    accuracy: Optional[float] = None
    timestamp: str

class GPSPointResponse(BaseModel):
    id: int
    patrol_id: int
    latitude: float
    longitude: float
    accuracy: Optional[float] = None
    timestamp: str
    
    class Config:
        from_attributes = True

class CheckpointVisitCreate(BaseModel):
    checkpoint_id: int
    actual_latitude: float
    actual_longitude: float
    gps_accuracy: Optional[float] = None
    visited_at: str
    notes: str = ""

class CheckpointVisitResponse(BaseModel):
    id: int
    patrol_id: int
    checkpoint_id: int
    actual_latitude: float
    actual_longitude: float
    distance_meters: float
    gps_accuracy: Optional[float] = None
    visited_at: str
    is_valid: bool
    notes: str
    
    class Config:
        from_attributes = True

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    token_data = auth.decode_token(token)
    if token_data is None:
        raise credentials_exception
    
    user = db.query(models.User).filter(models.User.username == token_data.username).first()
    if user is None:
        raise credentials_exception
    return user

# === AUTH ENDPOINTS ===

@app.post("/auth/register", response_model=UserResponse)
def register(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    
    hashed_password = auth.get_password_hash(user.password)
    db_user = models.User(
        username=user.username,
        email=user.email,
        password_hash=hashed_password,
        full_name=user.full_name
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

@app.post("/auth/login", response_model=auth.Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not auth.verify_password(form_data.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=auth.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = auth.create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/auth/me", response_model=UserResponse)
def get_me(current_user: models.User = Depends(get_current_user)):
    return current_user

# === OBJECTS ENDPOINTS ===

@app.get("/objects", response_model=List[ObjectResponse])
def get_objects(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    objects = db.query(models.SecurityObject).all()
    return objects

@app.post("/objects", response_model=ObjectResponse)
def create_object(obj: ObjectCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_object = models.SecurityObject(**obj.dict())
    db.add(db_object)
    db.commit()
    db.refresh(db_object)
    return db_object

@app.get("/objects/{object_id}", response_model=ObjectResponse)
def get_object(object_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    obj = db.query(models.SecurityObject).filter(models.SecurityObject.id == object_id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Object not found")
    return obj

# === CHECKPOINTS ENDPOINTS ===

@app.get("/checkpoints", response_model=List[CheckpointResponse])
def get_checkpoints(object_id: Optional[int] = None, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    query = db.query(models.Checkpoint)
    if object_id:
        query = query.filter(models.Checkpoint.object_id == object_id)
    checkpoints = query.filter(models.Checkpoint.is_active == True).all()
    return checkpoints

@app.post("/checkpoints", response_model=CheckpointResponse)
def create_checkpoint(checkpoint: CheckpointCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_checkpoint = models.Checkpoint(**checkpoint.dict())
    db.add(db_checkpoint)
    db.commit()
    db.refresh(db_checkpoint)
    return db_checkpoint

@app.put("/checkpoints/{checkpoint_id}", response_model=CheckpointResponse)
def update_checkpoint(checkpoint_id: int, checkpoint: CheckpointCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_checkpoint = db.query(models.Checkpoint).filter(models.Checkpoint.id == checkpoint_id).first()
    if not db_checkpoint:
        raise HTTPException(status_code=404, detail="Checkpoint not found")
    
    for key, value in checkpoint.dict().items():
        setattr(db_checkpoint, key, value)
    
    db.commit()
    db.refresh(db_checkpoint)
    return db_checkpoint

@app.delete("/checkpoints/{checkpoint_id}")
def delete_checkpoint(checkpoint_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_checkpoint = db.query(models.Checkpoint).filter(models.Checkpoint.id == checkpoint_id).first()
    if not db_checkpoint:
        raise HTTPException(status_code=404, detail="Checkpoint not found")
    
    db_checkpoint.is_active = False
    db.commit()
    return {"message": "Checkpoint deleted"}

# === PATROLS ENDPOINTS ===

@app.get("/patrols", response_model=List[PatrolResponse])
def get_patrols(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrols = db.query(models.Patrol).filter(models.Patrol.user_id == current_user.id).all()
    return patrols

@app.post("/patrols", response_model=PatrolResponse)
def create_patrol(patrol: PatrolCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    checkpoints_count = db.query(models.Checkpoint).filter(
        models.Checkpoint.object_id == patrol.object_id,
        models.Checkpoint.is_required == True,
        models.Checkpoint.is_active == True
    ).count()
    
    db_patrol = models.Patrol(
        user_id=current_user.id,
        object_id=patrol.object_id,
        start_time=datetime.utcnow().isoformat(),
        start_latitude=patrol.start_latitude,
        start_longitude=patrol.start_longitude,
        notes=patrol.notes,
        checkpoints_required=checkpoints_count,
        checkpoints_completed=0
    )
    db.add(db_patrol)
    db.commit()
    db.refresh(db_patrol)
    return db_patrol

@app.get("/patrols/active", response_model=List[PatrolResponse])
def get_active_patrols(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrols = db.query(models.Patrol).filter(
        models.Patrol.status == "in_progress"
    ).all()
    return patrols

@app.get("/patrols/{patrol_id}", response_model=PatrolResponse)
def get_patrol(patrol_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(
        models.Patrol.id == patrol_id,
        models.Patrol.user_id == current_user.id
    ).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    return patrol

@app.put("/patrols/{patrol_id}/complete")
def complete_patrol(patrol_id: int, end_time: str, end_latitude: Optional[float] = None, end_longitude: Optional[float] = None, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(
        models.Patrol.id == patrol_id,
        models.Patrol.user_id == current_user.id
    ).first()
    
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    patrol.end_time = end_time
    patrol.end_latitude = end_latitude
    patrol.end_longitude = end_longitude
    patrol.status = "completed"
    db.commit()
    
    return {"message": "Patrol completed"}

# === GPS ENDPOINTS ===

@app.post("/patrols/{patrol_id}/gps-track")
def add_gps_points(patrol_id: int, points: List[GPSPointCreate], db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(
        models.Patrol.id == patrol_id,
        models.Patrol.user_id == current_user.id
    ).first()
    
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    for point in points:
        db_point = models.GPSPoint(
            patrol_id=patrol_id,
            latitude=point.latitude,
            longitude=point.longitude,
            accuracy=point.accuracy,
            timestamp=point.timestamp
        )
        db.add(db_point)
    
    db.commit()
    return {"message": f"{len(points)} GPS points added"}

@app.get("/patrols/{patrol_id}/gps-track", response_model=List[GPSPointResponse])
def get_gps_track(patrol_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    points = db.query(models.GPSPoint).filter(models.GPSPoint.patrol_id == patrol_id).all()
    return points

@app.get("/patrols/{patrol_id}/live-position")
def get_live_position(patrol_id: int, db: Session = Depends(get_db)):
    point = db.query(models.GPSPoint).filter(
        models.GPSPoint.patrol_id == patrol_id
    ).order_by(models.GPSPoint.timestamp.desc()).first()
    
    if not point:
        return None
    
    return {
        "latitude": point.latitude,
        "longitude": point.longitude,
        "accuracy": point.accuracy,
        "timestamp": point.timestamp
    }

# === CHECKPOINT VISITS ENDPOINTS ===

@app.post("/patrols/{patrol_id}/checkpoints", response_model=CheckpointVisitResponse)
def visit_checkpoint(patrol_id: int, visit: CheckpointVisitCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(
        models.Patrol.id == patrol_id,
        models.Patrol.user_id == current_user.id
    ).first()
    
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    checkpoint = db.query(models.Checkpoint).filter(models.Checkpoint.id == visit.checkpoint_id).first()
    if not checkpoint:
        raise HTTPException(status_code=404, detail="Checkpoint not found")
    
    distance = calculate_distance(
        visit.actual_latitude,
        visit.actual_longitude,
        checkpoint.latitude,
        checkpoint.longitude
    )
    
    is_valid = distance <= checkpoint.radius
    
    db_visit = models.CheckpointVisit(
        patrol_id=patrol_id,
        checkpoint_id=visit.checkpoint_id,
        actual_latitude=visit.actual_latitude,
        actual_longitude=visit.actual_longitude,
        distance_meters=distance,
        gps_accuracy=visit.gps_accuracy,
        visited_at=visit.visited_at,
        is_valid=is_valid,
        notes=visit.notes
    )
    db.add(db_visit)
    
    if is_valid:
        patrol.checkpoints_completed += 1
    
    db.commit()
    db.refresh(db_visit)
    return db_visit

@app.get("/patrols/{patrol_id}/checkpoints", response_model=List[CheckpointVisitResponse])
def get_checkpoint_visits(patrol_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    patrol = db.query(models.Patrol).filter(models.Patrol.id == patrol_id).first()
    if not patrol:
        raise HTTPException(status_code=404, detail="Patrol not found")
    
    visits = db.query(models.CheckpointVisit).filter(models.CheckpointVisit.patrol_id == patrol_id).all()
    return visits

# === ROOT ===

@app.get("/")
def root():
    return {"message": "Security Patrol API", "version": "2.0.0"}
