#ifndef HIDE_GEO_H
#define HIDE_GEO_H
#include <stdbool.h>
typedef struct HideGeoReader HideGeoReader;
typedef struct {
    char city[192];
    char country[96];
    char country_code[3];
    double latitude;
    double longitude;
} HideGeoPlace;
HideGeoReader *hide_geo_open(const char *path);
void hide_geo_close(HideGeoReader *reader);
bool hide_geo_lookup(HideGeoReader *reader, const char *address, HideGeoPlace *place);
#endif
