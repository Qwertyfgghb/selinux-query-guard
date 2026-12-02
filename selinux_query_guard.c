#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>

KPM_NAME("logkiller_414");
KPM_VERSION("6.0.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Safe function-call log disabler for Linux 4.14");

typedef void (*void_fn_t)(void);

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    // Вызываем штатную функцию ядра console_silent() вместо прямой записи в память
    void_fn_t fn_console_silent = (void_fn_t)kallsyms_lookup_name("console_silent");
    if (fn_console_silent) {
        fn_console_silent();
    }

    // Вызываем штатную функцию ядра tracing_off()
    void_fn_t fn_tracing_off = (void_fn_t)kallsyms_lookup_name("tracing_off");
    if (fn_tracing_off) {
        fn_tracing_off();
    }

    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    void_fn_t fn_console_verbose = (void_fn_t)kallsyms_lookup_name("console_verbose");
    if (fn_console_verbose) {
        fn_console_verbose();
    }
    return 0;
}

KPM_INIT(logkiller_init);
KPM_EXIT(logkiller_exit);
