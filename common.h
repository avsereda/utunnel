#ifndef COMMON_H
#define COMMON_H

#include <time.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>
#include <assert.h>

#define _GCC_INLINE inline __attribute__ ((__always_inline__))

#ifdef _DEBUG
/**
 * Logs a message to the standard error stream with a newline character at the end.
 *
 * @param fmt The format string for the message. If this is NULL, no logging occurs.
 * @param ... Variable arguments to be formatted according to the format string.
 */
static inline void __log_message(const char *fmt, ...)
{
  va_list args;

  if (fmt == NULL)
    return;
  va_start(args, fmt);
  vfprintf(stderr, fmt, args);
  va_end(args);
  fprintf(stderr, "\n\n");
}

/**
 * Provides the current timestamp in seconds.
 *
 * This function returns a double representing the number of seconds since
 * the system's clock was initialized. The timestamp is calculated using
 * `clock_gettime(CLOCK_REALTIME, ...)`, which is the most precise way to get
 * the current time on Linux systems. The result is then converted to a
 * double and subtracted by an initial value stored in `init_ts` (only done once,
 * when the system clock is first initialized). This approach provides a monotonically
 * increasing timestamp.
 */
static _GCC_INLINE double _time_stamp(void)
{
  double ts = .0f;
  struct timespec tp = { 0 };
  static double init_ts = .0f;
  static bool init_flag = false;

  if ( clock_gettime(CLOCK_REALTIME, &tp) == -1 )
    return ts;

  ts = (double) tp.tv_sec + (double)tp.tv_nsec / 1000;
  if (!init_flag)
    init_ts = ts;

  return ts - init_ts;
}

/**
 * Logs an informational message with a timestamp.
 *
 * This macro provides a convenient way to log information messages with a
 * timestamp. The format of the log message is specified in `fmt`, which may contain
 * placeholders for additional information. The current file name, line number,
 * and function name are automatically included in the log message.
 */
#define LOG_INFO(fmt, ...)                                                                                     \
  do {                                                                                                          \
    __log_message( " [%10.04f]: %s.%d:%s(): info: " fmt,  _time_stamp(), __FILE__, __LINE__, __FUNCTION__, ##__VA_ARGS__ );    \
  } while ( 0 );

#define LOG_WARN(fmt, ...)                                                                                     \
  do {                                                                                                          \
    __log_message( " [%10.04f]: %s.%d:%s(): warning: " fmt, _time_stamp(), __FILE__, __LINE__, __FUNCTION__, ##__VA_ARGS__ );  \
  } while ( 0 );

#define LOG_ERROR(fmt, ...)                                                                                     \
  do {                                                                                                          \
    __log_message( " [%10.04f]: %s.%d:%s(): error: " fmt, _time_stamp(), __FILE__, __LINE__, __FUNCTION__, ##__VA_ARGS__ );    \
  } while ( 0 );

#define RETURN_IF_FAIL(exp)                                                                   \
  do {                                                                                        \
    if ( !(exp) ) {                                                                           \
      __log_message ("%s.%d:%s (): '" #exp "' failed.",  __FILE__, __LINE__, __FUNCTION__);   \
      abort ();                                                                               \
      return;                                                                                 \
    }                                                                                         \
  } while ( 0 );

#define RETURN_VAL_IF_FAIL(exp, val)                                                          \
  do {                                                                                        \
    if ( !(exp) ) {                                                                           \
      __log_message ("%s.%d:%s (): '" #exp "' failed.", __FILE__, __LINE__, __FUNCTION__);    \
      return (val);                                                                           \
    }                                                                                         \
  } while ( 0 );
#else
#define RETURN_IF_FAIL(exp)                                                                   \
  do {                                                                                        \
    if ( !(exp) ) {                                                                           \
      return;                                                                                 \
    }                                                                                         \
  } while ( 0 );

#define RETURN_VAL_IF_FAIL(exp, val)                                                          \
  do {                                                                                        \
    if ( !(exp) ) {                                                                           \
      return (val);                                                                           \
    }                                                                                         \
  } while ( 0 );

#define LOG_INFO(fmt, ...)
#define LOG_WARN(fmt, ...)
#define LOG_ERROR(fmt, ...)
#endif

#endif // COMMON_H