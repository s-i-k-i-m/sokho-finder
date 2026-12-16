"""File and image metadata module: cryptographic hashes, EXIF tags, and GPS extraction."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Optional


def _compute_hashes(file_path: Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(65536):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def _ratio_to_float(val: Any) -> float:
    if hasattr(val, "num") and hasattr(val, "den"):
        return float(val.num) / float(val.den) if val.den else 0.0
    if isinstance(val, tuple) and len(val) == 2:
        return float(val[0]) / float(val[1]) if val[1] else 0.0
    return float(val)


def _dms_to_decimal(dms: Any, ref: str) -> Optional[float]:
    try:
        vals = [_ratio_to_float(v) for v in dms]
        if len(vals) != 3:
            return None
        dec = vals[0] + vals[1] / 60.0 + vals[2] / 3600.0
        if ref.upper() in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def _extract_exif_exifread(file_path: Path) -> dict[str, Any]:
    import exifread

    with file_path.open("rb") as fh:
        tags = exifread.process_file(fh, details=False)
    cleaned: dict[str, str] = {}
    for k, v in tags.items():
        if k not in ("JPEGThumbnail", "TIFFThumbnail"):
            cleaned[k] = str(v)

    gps: dict[str, Any] = {}
    lat_tag = tags.get("GPS GPSLatitude")
    lat_ref = str(tags.get("GPS GPSLatitudeRef") or "N")
    lon_tag = tags.get("GPS GPSLongitude")
    lon_ref = str(tags.get("GPS GPSLongitudeRef") or "E")
    if lat_tag and lon_tag:
        lat = _dms_to_decimal(lat_tag.values, lat_ref)
        lon = _dms_to_decimal(lon_tag.values, lon_ref)
        if lat is not None and lon is not None:
            gps = {
                "latitude": lat,
                "longitude": lon,
                "maps_url": f"https://maps.google.com/?q={lat},{lon}",
            }
    return {"tags": cleaned, "gps": gps, "engine": "ExifRead"}


def _extract_exif_pillow(file_path: Path) -> dict[str, Any]:
    from PIL import ExifTags, Image

    with Image.open(file_path) as img:
        info: dict[str, Any] = {
            "format": img.format,
            "dimensions": f"{img.width}x{img.height}",
            "mode": img.mode,
            "tags": {},
            "gps": {},
            "engine": "Pillow",
        }
        raw_exif = img.getexif()
        if not raw_exif:
            return info
        for tag_id, value in raw_exif.items():
            tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
            info["tags"][str(tag_name)] = str(value)[:200]
        gps_ifd = raw_exif.get_ifd(0x8825) if hasattr(raw_exif, "get_ifd") else {}
        if gps_ifd:
            gps_named = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
            if "GPSLatitude" in gps_named and "GPSLongitude" in gps_named:
                lat = _dms_to_decimal(
                    gps_named["GPSLatitude"], str(gps_named.get("GPSLatitudeRef", "N"))
                )
                lon = _dms_to_decimal(
                    gps_named["GPSLongitude"], str(gps_named.get("GPSLongitudeRef", "E"))
                )
                if lat is not None and lon is not None:
                    info["gps"] = {
                        "latitude": lat,
                        "longitude": lon,
                        "maps_url": f"https://maps.google.com/?q={lat},{lon}",
                    }
        return info


def run_image_metadata(file_path: Path) -> dict[str, Any]:
    """Compute file hashes and extract EXIF/GPS metadata from an image or file."""
    if not file_path.exists() or not file_path.is_file():
        return {"path": str(file_path), "exists": False, "warning": "Target file not found."}

    result: dict[str, Any] = {
        "path": str(file_path),
        "filename": file_path.name,
        "size_bytes": file_path.stat().st_size,
        "exists": True,
        "hashes": _compute_hashes(file_path),
        "tags": {},
        "gps": {},
    }

    for extractor in (_extract_exif_pillow, _extract_exif_exifread):
        try:
            exif_data = extractor(file_path)
            result.update(exif_data)
            return result
        except ImportError:
            continue
        except Exception as exc:
            result["warning"] = f"EXIF extraction failed: {exc}"
            return result

    result["note"] = "Install pillow or ExifRead to extract full EXIF metadata."
    return result
