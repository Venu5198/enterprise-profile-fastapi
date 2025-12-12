FROM python:3.11-slim

# Create app directory
WORKDIR /app

# Install system dependencies (needed for bcrypt, passlib sometimes)
RUN apt-get update && apt-get install -y build-essential && apt-get clean

# Copy dependency list
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Expose port for Cloud Run
ENV PORT=8080

# Run server
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
