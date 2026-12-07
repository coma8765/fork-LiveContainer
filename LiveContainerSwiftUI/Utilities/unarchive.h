#import <Foundation/Foundation.h>

extern int extract(NSString* fileToExtract, NSString* extractionPath, NSProgress* progress);

extern int extractProtectedIPA(NSString *source, NSString *destination, NSProgress *progress);
