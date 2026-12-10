import re
import math


GEOHASH_ALPHABET = "0123456789bcdefghjkmnpqrstuvwxyz"
PLUS_ALPHABET = "23456789CFGHJMPQRVWX"
MGRS_BANDS = "CDEFGHJKLMNPQRSTUVWX"
MGRS_ROW_LETTERS = "ABCDEFGHJKLMNPQRSTUV"
MGRS_COLUMN_SETS = ("ABCDEFGH", "JKLMNPQR", "STUVWXYZ")


def _parse_decimal(value):
    parts = [part.strip() for part in value.split(",")]
    if len(parts) != 2:
        raise ValueError("Enter latitude and longitude separated by a comma.")
    try:
        latitude, longitude = map(float, parts)
    except ValueError as error:
        raise ValueError("Latitude and longitude must be decimal numbers.") from error
    _validate(latitude, longitude)
    return latitude, longitude


def _validate(latitude, longitude):
    if not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
        raise ValueError("Latitude must be -90..90 and longitude -180..180.")


def _format_dms(value, latitude):
    direction = ("N" if value >= 0 else "S") if latitude else ("E" if value >= 0 else "W")
    absolute = abs(value)
    degrees = int(absolute)
    minutes_float = (absolute - degrees) * 60
    minutes = int(minutes_float)
    seconds = (minutes_float - minutes) * 60
    return f"{degrees}° {minutes}' {seconds:.2f}\" {direction}"


def _parse_dms(value):
    match = re.fullmatch(
        r"\s*(\d+(?:\.\d+)?)\s*°?\s*(\d+(?:\.\d+)?)?\s*'?\s*"
        r"(\d+(?:\.\d+)?)?\s*\"?\s*([NSEW])\s*",
        value,
        re.I,
    )
    if not match:
        raise ValueError("Invalid DMS coordinate.")
    degrees, minutes, seconds, direction = match.groups()
    result = float(degrees)
    if minutes:
        result += float(minutes) / 60
    if seconds:
        result += float(seconds) / 3600
    if direction.upper() in ("S", "W"):
        result *= -1
    return result


def _geohash_encode(latitude, longitude, precision=12):
    even = True
    bit = 0
    character = 0
    result = []
    latitude_range = [-90.0, 90.0]
    longitude_range = [-180.0, 180.0]
    while len(result) < precision:
        if even:
            midpoint = sum(longitude_range) / 2
            if longitude > midpoint:
                character |= 1 << (4 - bit)
                longitude_range[0] = midpoint
            else:
                longitude_range[1] = midpoint
        else:
            midpoint = sum(latitude_range) / 2
            if latitude > midpoint:
                character |= 1 << (4 - bit)
                latitude_range[0] = midpoint
            else:
                latitude_range[1] = midpoint
        even = not even
        if bit < 4:
            bit += 1
        else:
            result.append(GEOHASH_ALPHABET[character])
            bit = 0
            character = 0
    return "".join(result)


def _geohash_decode(code):
    code = code.strip().lower()
    if not code or any(char not in GEOHASH_ALPHABET for char in code):
        raise ValueError("Invalid geohash.")
    even = True
    latitude_range = [-90.0, 90.0]
    longitude_range = [-180.0, 180.0]
    for char in code:
        value = GEOHASH_ALPHABET.index(char)
        for mask in (16, 8, 4, 2, 1):
            if even:
                midpoint = sum(longitude_range) / 2
                if value & mask:
                    longitude_range[0] = midpoint
                else:
                    longitude_range[1] = midpoint
            else:
                midpoint = sum(latitude_range) / 2
                if value & mask:
                    latitude_range[0] = midpoint
                else:
                    latitude_range[1] = midpoint
            even = not even
    return (
        sum(latitude_range) / 2,
        sum(longitude_range) / 2,
    )


def _plus_encode(latitude, longitude):
    latitude = max(-90.0, min(90.0, latitude))
    longitude = ((longitude + 180.0) % 360.0) - 180.0
    lat_value = math.floor(latitude * 25_000_000) + 90 * 25_000_000
    lng_value = math.floor(longitude * 8_192_000) + 180 * 8_192_000
    lat_value = max(0, min(180 * 25_000_000 - 1, lat_value))
    lng_value %= 360 * 8_192_000
    lat_value //= 5 ** 5
    lng_value //= 4 ** 5

    code = ""
    for _ in range(5):
        code = PLUS_ALPHABET[lng_value % 20] + code
        code = PLUS_ALPHABET[lat_value % 20] + code
        lat_value //= 20
        lng_value //= 20
    code = code[:8] + "+" + code[8:]
    return code[:11]


def _plus_decode(code):
    code = code.strip().upper().replace("+", "")
    if len(code) < 10 or any(char not in PLUS_ALPHABET for char in code[:10]):
        raise ValueError("Invalid Plus Code.")
    latitude = -90.0 * 8000
    longitude = -180.0 * 8000
    place = 20 ** 4
    for index in range(0, 10, 2):
        latitude += PLUS_ALPHABET.index(code[index]) * place
        longitude += PLUS_ALPHABET.index(code[index + 1]) * place
        if index < 8:
            place //= 20
    return (
        latitude / 8000 + 0.000125 / 2,
        longitude / 8000 + 0.000125 / 2,
    )


def _utm_from_latlon(latitude, longitude, zone):
    a = 6378137.0
    eccentricity = 0.00669438
    eccentricity_prime = 0.006739497
    k0 = 0.9996
    longitude_origin = (zone - 1) * 6 - 180 + 3
    lat = math.radians(latitude)
    lon = math.radians(longitude - longitude_origin)
    n = a / math.sqrt(1 - eccentricity * math.sin(lat) ** 2)
    t = math.tan(lat) ** 2
    c = eccentricity_prime * math.cos(lat) ** 2
    a_term = math.cos(lat) * lon
    m = a * (
        (1 - eccentricity / 4 - 3 * eccentricity ** 2 / 64
         - 5 * eccentricity ** 3 / 256) * lat
        - (3 * eccentricity / 8 + 3 * eccentricity ** 2 / 32
           + 45 * eccentricity ** 3 / 1024) * math.sin(2 * lat)
        + (15 * eccentricity ** 2 / 256 + 45 * eccentricity ** 3 / 1024)
        * math.sin(4 * lat)
        - (35 * eccentricity ** 3 / 3072) * math.sin(6 * lat)
    )
    easting = k0 * n * (
        a_term + (1 - t + c) * a_term ** 3 / 6
        + (5 - 18 * t + t ** 2 + 72 * c - 58 * eccentricity_prime)
        * a_term ** 5 / 120
    ) + 500000
    northing = k0 * (
        m + n * math.tan(lat) * (
            a_term ** 2 / 2
            + (5 - t + 9 * c + 4 * c ** 2) * a_term ** 4 / 24
            + (61 - 58 * t + t ** 2 + 600 * c - 330 * eccentricity_prime)
            * a_term ** 6 / 720
        )
    )
    if latitude < 0:
        northing += 10000000
    return easting, northing


def _latlon_from_utm(easting, northing, zone, northern):
    a = 6378137.0
    eccentricity = 0.00669438
    eccentricity_prime = 0.006739497
    k0 = 0.9996
    x = easting - 500000
    y = northing if northern else northing - 10000000
    m = y / k0
    mu = m / (
        a * (1 - eccentricity / 4 - 3 * eccentricity ** 2 / 64
             - 5 * eccentricity ** 3 / 256)
    )
    e1 = (1 - math.sqrt(1 - eccentricity)) / (
        1 + math.sqrt(1 - eccentricity)
    )
    phi1 = (
        mu
        + (3 * e1 / 2 - 27 * e1 ** 3 / 32) * math.sin(2 * mu)
        + (21 * e1 ** 2 / 16 - 55 * e1 ** 4 / 32) * math.sin(4 * mu)
        + (151 * e1 ** 3 / 96) * math.sin(6 * mu)
        + (1097 * e1 ** 4 / 512) * math.sin(8 * mu)
    )
    n1 = a / math.sqrt(1 - eccentricity * math.sin(phi1) ** 2)
    t1 = math.tan(phi1) ** 2
    c1 = eccentricity_prime * math.cos(phi1) ** 2
    d = x / (n1 * k0)
    latitude = phi1 - (
        n1 * math.tan(phi1) / (
            a * (1 - eccentricity * math.sin(phi1) ** 2) ** 0.5
        )
    ) * (
        d ** 2 / 2
        - (5 + 3 * t1 + 10 * c1 - 4 * c1 ** 2 - 9 * eccentricity_prime)
        * d ** 4 / 24
        + (61 + 90 * t1 + 298 * c1 + 45 * t1 ** 2
           - 252 * eccentricity_prime - 3 * c1 ** 2) * d ** 6 / 720
    )
    longitude_origin = (zone - 1) * 6 - 180 + 3
    longitude = math.degrees(
        math.radians(longitude_origin)
        + (
            d - (1 + 2 * t1 + c1) * d ** 3 / 6
            + (5 - 2 * c1 + 28 * t1 - 3 * c1 ** 2
               + 8 * eccentricity_prime + 24 * t1 ** 2) * d ** 5 / 120
        ) / math.cos(phi1)
    )
    return math.degrees(latitude), longitude


def _mgrs_encode(latitude, longitude):
    zone = min(60, max(1, int((longitude + 180) / 6) + 1))
    band_index = min(19, max(0, int((latitude + 80) / 8)))
    band = MGRS_BANDS[band_index]
    easting, northing = _utm_from_latlon(latitude, longitude, zone)
    column_index = int(easting // 100000)
    column_letter = MGRS_COLUMN_SETS[(zone - 1) % 3][column_index - 1]
    row_index = int(northing // 100000) % 20
    if zone % 2 == 0:
        row_index = (row_index + 5) % 20
    row_letter = MGRS_ROW_LETTERS[row_index]
    easting_digits = int(round(easting - (column_index * 100000)))
    northing_digits = int(round(northing - (int(northing // 100000) * 100000)))
    return (
        f"{zone:02d}{band}{column_letter}{row_letter}"
        f"{easting_digits:05d}{northing_digits:05d}"
    )


def _mgrs_decode(code):
    match = re.fullmatch(
        r"(\d{1,2})([C-HJ-NP-X])([A-HJ-NP-Z])([A-HJ-NP-V])"
        r"(\d{10})",
        code.strip().upper(),
    )
    if not match:
        raise ValueError("Invalid MGRS coordinate.")
    zone_text, band, column, row, digits = match.groups()
    zone = int(zone_text)
    if zone < 1 or zone > 60:
        raise ValueError("Invalid MGRS zone.")
    band_index = MGRS_BANDS.index(band)
    band_center = -80 + band_index * 8 + 4
    northern = band >= "N"
    column_index = MGRS_COLUMN_SETS[(zone - 1) % 3].index(column) + 1
    row_index = MGRS_ROW_LETTERS.index(row)
    if zone % 2 == 0:
        row_index = (row_index - 5) % 20
    easting = column_index * 100000 + int(digits[:5])
    northing_remainder = int(digits[5:])
    candidate = row_index * 100000 + northing_remainder
    longitude_origin = (zone - 1) * 6 - 180 + 3
    band_northing = _utm_from_latlon(
        band_center, longitude_origin, zone
    )[1]
    cycle = 2_000_000
    northing = candidate + round(
        (band_northing - candidate) / cycle
    ) * cycle
    if northing < 0:
        northing += cycle
    if northing > 10000000:
        northing -= cycle
    return _latlon_from_utm(easting, northing, zone, northern)


def encode(mode, latitude, longitude):
    try:
        latitude, longitude = float(latitude), float(longitude)
    except (TypeError, ValueError) as error:
        raise ValueError("Latitude and longitude must be numbers.") from error
    _validate(latitude, longitude)

    mode = mode.strip().lower()
    if mode == "decimal_dms":
        return f"{_format_dms(latitude, True)}\n{_format_dms(longitude, False)}"
    if mode == "geohash":
        return _geohash_encode(latitude, longitude)
    if mode == "plus_code":
        return _plus_encode(latitude, longitude)
    if mode == "mgrs":
        return _mgrs_encode(latitude, longitude)
    raise ValueError(f"Unsupported location encoding format: {mode}")


def decode(mode, value):
    mode = mode.strip().lower()
    value = value.strip()

    if mode == "decimal_dms":
        parts = [part.strip() for part in value.splitlines()]
        if len(parts) == 2:
            latitude, longitude = _parse_dms(parts[0]), _parse_dms(parts[1])
        else:
            latitude, longitude = _parse_decimal(value)
        _validate(latitude, longitude)
        return f"{latitude:.6f}, {longitude:.6f}"

    if mode == "geohash":
        latitude, longitude = _geohash_decode(value)
        return f"{latitude:.6f}, {longitude:.6f}"

    if mode == "plus_code":
        try:
            latitude, longitude = _plus_decode(value)
            return f"{latitude:.6f}, {longitude:.6f}"
        except Exception as error:
            raise ValueError("Invalid Plus Code.") from error

    if mode == "mgrs":
        try:
            latitude, longitude = _mgrs_decode(value)
            return f"{latitude:.6f}, {longitude:.6f}"
        except Exception as error:
            raise ValueError("Invalid MGRS coordinate.") from error

    raise ValueError(f"Unsupported location decoding format: {mode}")
