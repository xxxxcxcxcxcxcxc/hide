#include "HideGeo.h"
#include "maxminddb.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

struct HideGeoReader {
    MMDB_s database;
};

HideGeoReader *hide_geo_open(const char *path) {
    HideGeoReader *reader = calloc(1, sizeof(*reader));
    if (!reader) { return NULL; }
    if (MMDB_open(path, MMDB_MODE_MMAP, &reader->database) != MMDB_SUCCESS) {
        free(reader);
        return NULL;
    }
    return reader;
}

void hide_geo_close(HideGeoReader *reader) {
    if (reader) {
        MMDB_close(&reader->database);
        free(reader);
    }
}

static void copy_name(MMDB_entry_s *entry, const char *field, char *buffer, size_t capacity) {
    MMDB_entry_data_s data = {0};
    if (MMDB_get_value(entry, &data, field, "names", "en", NULL) != MMDB_SUCCESS ||
        !data.has_data || data.type != MMDB_DATA_TYPE_UTF8_STRING) { return; }
    size_t count = data.data_size < capacity - 1 ? data.data_size : capacity - 1;
    memcpy(buffer, data.utf8_string, count);
    buffer[count] = '\0';
}

static bool coordinate(MMDB_entry_s *entry, const char *field, double *result) {
    MMDB_entry_data_s data = {0};
    if (MMDB_get_value(entry, &data, "location", field, NULL) != MMDB_SUCCESS || !data.has_data) {
        return false;
    }
    if (data.type == MMDB_DATA_TYPE_DOUBLE) *result = data.double_value;
    else if (data.type == MMDB_DATA_TYPE_FLOAT) *result = data.float_value;
    else return false;
    return isfinite(*result);
}

bool hide_geo_lookup(HideGeoReader *reader, const char *address, HideGeoPlace *place) {
    if (!reader || !address || !place) return false;
    struct sockaddr_in v4 = {0};
    struct sockaddr_in6 v6 = {0};
    const struct sockaddr *numeric = NULL;
    if (inet_pton(AF_INET, address, &v4.sin_addr) == 1) {
        v4.sin_family = AF_INET;
        numeric = (const struct sockaddr *)&v4;
    } else if (inet_pton(AF_INET6, address, &v6.sin6_addr) == 1) {
        v6.sin6_family = AF_INET6;
        numeric = (const struct sockaddr *)&v6;
    } else return false;
    int error = MMDB_SUCCESS;
    MMDB_lookup_result_s result = MMDB_lookup_sockaddr(&reader->database, numeric, &error);
    if (error != MMDB_SUCCESS || !result.found_entry) return false;
    memset(place, 0, sizeof(*place));
    if (!coordinate(&result.entry, "latitude", &place->latitude) ||
        !coordinate(&result.entry, "longitude", &place->longitude) ||
        fabs(place->latitude) > 90 || fabs(place->longitude) > 180) return false;
    copy_name(&result.entry, "city", place->city, sizeof(place->city));
    copy_name(&result.entry, "country", place->country, sizeof(place->country));
    MMDB_entry_data_s code = {0};
    if (MMDB_get_value(&result.entry, &code, "country", "iso_code", NULL) == MMDB_SUCCESS &&
        code.has_data && code.type == MMDB_DATA_TYPE_UTF8_STRING && code.data_size == 2) {
        memcpy(place->country_code, code.utf8_string, 2);
    }
    return place->city[0] != '\0' || place->country[0] != '\0';
}
