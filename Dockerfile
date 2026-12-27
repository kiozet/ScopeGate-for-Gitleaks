FROM python:3.12-slim AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
COPY scripts/install_scanner.py scripts/
RUN python -m pip install --no-cache-dir --prefix=/install . && \
    PYTHONPATH=/install/lib/python3.12/site-packages python scripts/install_scanner.py

FROM python:3.12-slim
WORKDIR /app
COPY LICENSE ./
COPY --from=build /install/ /usr/local/
COPY --from=build /build/.tools/gitleaks /usr/local/bin/gitleaks
COPY --from=build /build/.tools/GITLEAKS-LICENSE /usr/local/share/licenses/gitleaks/LICENSE
COPY configs/ configs/
COPY exceptions/ exceptions/
COPY scripts/apply_exceptions.py scripts/
COPY tests/fixtures/offline_demo.py tests/fixtures/
RUN chmod -R a+rX /app
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
CMD ["python", "-I", "tests/fixtures/offline_demo.py", "--temp-root", "/tmp"]
