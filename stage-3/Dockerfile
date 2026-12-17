FROM python:3.12-slim
LABEL org.opencontainers.image.title="Exposure Stage 3"
WORKDIR /srv
ENV PORT=8080 DATA_DIR=/srv/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN mkdir /srv/data && chown 65534:65534 /srv/data
COPY app/*.py app/dashboard.html ./app/
USER 65534:65534
EXPOSE 8080
CMD ["python", "-m", "app.server"]
