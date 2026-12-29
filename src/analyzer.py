"""URL'lerden HTTP başlıklarını çeken ve güvenlik açısından değerlendiren analiz motoru.

Bu modül iki ana fonksiyon sunar:

* :func:`analyze_url` - bir URL'e istek atar, yönlendirmeleri takip eder ve
  bağlantı/yanıt bilgilerini toplar.
* :func:`analyze_headers` - toplanan HTTP başlıklarını
  :data:`src.headers_config.SECURITY_HEADERS` kurallarına göre değerlendirir.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.exceptions import ConnectionError, RequestException, SSLError, Timeout

try:
    from curl_cffi import requests as cffi_requests
    from curl_cffi.requests import exceptions as _cffi_exceptions  # noqa: F401
    _CURL_CFFI_AVAILABLE = True
except ImportError:
    cffi_requests = None  # type: ignore[assignment]
    _CURL_CFFI_AVAILABLE = False

from src.headers_config import SECURITY_HEADERS

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
DEFAULT_TIMEOUT = 20

_BROWSER_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
    "Accept-Encoding": "gzip, deflate, br",
    "Upgrade-Insecure-Requests": "1",
}


def _validate_timeout(timeout: int | float) -> None:
    """Zaman aşımının pozitif bir sayı olduğunu doğrular."""
    if isinstance(timeout, bool) or timeout <= 0:
        raise ValueError("Zaman aşımı (timeout) 0'dan büyük olmalıdır.")


def _exception_tuple(base: type[Exception], *cffi_names: str) -> tuple[type[Exception], ...]:
    """requests ve (mevcutsa) curl_cffi istisna sınıflarını birleştirir."""
    types: list[type[Exception]] = [base]
    if _CURL_CFFI_AVAILABLE and cffi_requests is not None:
        cffi_excs = getattr(cffi_requests, "exceptions", None)
        for name in cffi_names:
            exc_type = getattr(cffi_excs, name, None)
            if (
                isinstance(exc_type, type)
                and issubclass(exc_type, BaseException)
                and exc_type not in types
            ):
                types.append(exc_type)
    return tuple(types)


def _normalize_url_for_compare(raw_url: str) -> str:
    """Şema/alan adı harf durumunu ve boş yolu ('/' ile) normalize eder."""
    parts = urlsplit(raw_url)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))


def _was_redirected(request_url: str, response: Any) -> bool:
    """Yanıtın gerçek bir yönlendirme geçirip geçirmediğini döndürür."""
    if getattr(response, "history", None):
        return True
    redirect_count = getattr(response, "redirect_count", 0)
    if isinstance(redirect_count, int) and not isinstance(redirect_count, bool) and redirect_count > 0:
        return True
    return _normalize_url_for_compare(str(response.url)) != _normalize_url_for_compare(request_url)


def _fetch(url: str, timeout: int) -> Any:
    """curl_cffi varsa Chrome120 TLS parmakiziyle, yoksa requests ile GET atar."""
    _validate_timeout(timeout)
    if _CURL_CFFI_AVAILABLE:
        return cffi_requests.get(
            url,
            impersonate="chrome120",
            timeout=timeout,
            headers=_BROWSER_HEADERS,
            allow_redirects=True,
            stream=True,
        )
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, **_BROWSER_HEADERS})
    try:
        return session.get(url, timeout=timeout, allow_redirects=True, stream=True)
    finally:
        session.close()


def analyze_url(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Verilen URL'e istek atar ve bağlantı/yanıt bilgilerini döndürür.

    curl_cffi kuruluysa Chrome120 TLS parmakiziyle istek atılır; kurulu
    değilse standart requests kullanılır. HTTP'den HTTPS'e yönlendirmeler
    otomatik takip edilir.

    Returns:
        Aşağıdaki anahtarları içeren bir sözlük::

            {
                "url": str,
                "final_url": str,
                "status_code": int | None,
                "headers": dict,
                "redirected": bool,
                "https": bool,
                "error": str | None,
                "response_time_ms": float,
            }
    """
    _validate_timeout(timeout)

    result: dict[str, Any] = {
        "url": url,
        "final_url": url,
        "status_code": None,
        "headers": {},
        "redirected": False,
        "https": url.lower().startswith("https://"),
        "error": None,
        "response_time_ms": 0.0,
    }

    start = time.perf_counter()
    response = None

    try:
        response = _fetch(url, timeout)

        result["status_code"] = response.status_code
        result["final_url"] = str(response.url)
        result["headers"] = dict(response.headers)
        result["redirected"] = _was_redirected(url, response)
        result["https"] = str(response.url).lower().startswith("https://")

    except _exception_tuple(SSLError, "SSLError", "CertificateVerifyError"):
        result["error"] = "SSL sertifika hatası: Sitenin SSL sertifikası doğrulanamadı."
    except _exception_tuple(Timeout, "Timeout"):
        result["error"] = f"Bağlantı zaman aşımına uğradı ({timeout} saniye)."
    except _exception_tuple(ConnectionError, "ConnectionError"):
        result["error"] = "Bağlantı kurulamadı: Sunucuya erişilemiyor veya adres çözümlenemiyor."
    except _exception_tuple(RequestException, "RequestException") as exc:
        result["error"] = f"İstek sırasında bir hata oluştu: {exc}"
    except Exception as exc:
        result["error"] = f"İstek sırasında bir hata oluştu: {exc}"
    finally:
        if response is not None:
            close = getattr(response, "close", None)
            if callable(close):
                close()
        result["response_time_ms"] = round((time.perf_counter() - start) * 1000, 2)

    return result


def analyze_headers(headers: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Verilen HTTP başlıklarını :data:`SECURITY_HEADERS` kurallarına göre değerlendirir.

    Args:
        headers: HTTP yanıt başlıkları (anahtar büyük/küçük harf duyarsız ele alınır).

    Returns:
        Her güvenlik başlığı için ``{"present", "value", "valid", "score", "issues"}``
        içeren bir sözlük.
    """
    # Sunucudan gelen başlık adlarının büyük/küçük harf farklılıklarını ortadan
    # kaldırmak için küçük harfli bir eşleme oluştur.
    headers_lower = {key.lower(): value for key, value in headers.items()}

    results: dict[str, dict[str, Any]] = {}

    for header_name, config in SECURITY_HEADERS.items():
        value = headers_lower.get(header_name.lower())
        validation = config["validator"](value)

        results[header_name] = {
            "present": value is not None,
            "value": value or "",
            "valid": validation["valid"],
            "score": validation["score"],
            "issues": validation["issues"],
        }

    return results
