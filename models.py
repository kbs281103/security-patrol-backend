from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, Text, Index
from sqlalchemy.orm import relationship
from database import Base
from datetime import datetime

class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    full_name = Column(String, nullable=False)
    role = Column(String, default="guard")
    created_at = Column(DateTime, default=datetime.utcnow)
    
    patrols = relationship("Patrol", back_populates="user")

class SecurityObject(Base):
    __tablename__ = "security_objects"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    address = Column(String, nullable=False)
    description = Column(Text)
    center_latitude = Column(Float)
    center_longitude = Column(Float)
    map_zoom = Column(Integer, default=15)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    patrols = relationship("Patrol", back_populates="security_object")
    checkpoints = relationship("Checkpoint", back_populates="security_object")

class Checkpoint(Base):
    __tablename__ = "checkpoints"
    
    id = Column(Integer, primary_key=True, index=True)
    object_id = Column(Integer, ForeignKey("security_objects.id"), nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text)
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    radius = Column(Integer, default=30)
    is_required = Column(Boolean, default=True)
    order = Column(Integer)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    security_object = relationship("SecurityObject", back_populates="checkpoints")
    visits = relationship("CheckpointVisit", back_populates="checkpoint")

class Patrol(Base):
    __tablename__ = "patrols"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    object_id = Column(Integer, ForeignKey("security_objects.id"), nullable=False)
    start_time = Column(String, nullable=False)
    end_time = Column(String)
    start_latitude = Column(Float)
    start_longitude = Column(Float)
    end_latitude = Column(Float)
    end_longitude = Column(Float)
    status = Column(String, default="in_progress")
    notes = Column(Text)
    checkpoints_required = Column(Integer, default=0)
    checkpoints_completed = Column(Integer, default=0)
    total_distance = Column(Float)
    
    user = relationship("User", back_populates="patrols")
    security_object = relationship("SecurityObject", back_populates="patrols")
    gps_points = relationship("GPSPoint", back_populates="patrol")
    checkpoint_visits = relationship("CheckpointVisit", back_populates="patrol")

class CheckpointVisit(Base):
    __tablename__ = "checkpoint_visits"
    
    id = Column(Integer, primary_key=True, index=True)
    patrol_id = Column(Integer, ForeignKey("patrols.id"), nullable=False)
    checkpoint_id = Column(Integer, ForeignKey("checkpoints.id"), nullable=False)
    actual_latitude = Column(Float, nullable=False)
    actual_longitude = Column(Float, nullable=False)
    distance_meters = Column(Float, nullable=False)
    gps_accuracy = Column(Float)
    visited_at = Column(String, nullable=False)
    is_valid = Column(Boolean, nullable=False)
    notes = Column(Text)
    
    patrol = relationship("Patrol", back_populates="checkpoint_visits")
    checkpoint = relationship("Checkpoint", back_populates="visits")

class GPSPoint(Base):
    __tablename__ = "gps_points"
    __table_args__ = (
        Index('idx_patrol_timestamp', 'patrol_id', 'timestamp'),
    )
    
    id = Column(Integer, primary_key=True, index=True)
    patrol_id = Column(Integer, ForeignKey("patrols.id"), nullable=False)
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    accuracy = Column(Float)
    timestamp = Column(String, nullable=False)
    
    patrol = relationship("Patrol", back_populates="gps_points")
