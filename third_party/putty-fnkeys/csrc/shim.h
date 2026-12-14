




#include <assert.h>
#include <stdbool.h>
#include <stdio.h>


#define lenof(x) ((sizeof((x))) / (sizeof(*(x))))

typedef struct Terminal {
    int funky_type;
    bool vt52_mode;
} Terminal;
