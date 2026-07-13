#!/bin/bash
# Script to run the FastAPI server

echo "Starting Login Anomaly Detection API..."
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
