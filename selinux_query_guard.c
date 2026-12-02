#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>

KPM_NAME("logkiller_414");
KPM_VERSION("4.0.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Crash-free kernel log & trace disabler for Linux 4.14");

static void set_logs_enabled(int enable)
{
    // 1. Уровень вывода логов ядра (0 = полная тишина, 7 = стандарт)
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = enable ? 7 : 0;
    }

    // 2. Минимальный порог логов (разрешаем опускать до 0)
    int *minimum_console_loglevel = (int *)kallsyms_lookup_name("minimum_console_loglevel");
    if (minimum_console_loglevel) {
        *minimum_console_loglevel = enable ? 1 : 0;
    }

    // 3. Полное отключение трассировки ядра (ftrace / debugfs tracing)
    int *tracing_on = (int *)kallsyms_lookup_name("tracing_on");
    if (tracing_on) {
        *tracing_on = enable ? 1 : 0;
    }

    // 4. Блокировка записи в /dev/kmsg из пространства пользователя (devkmsg_log: 2 = OFF, 1 = ON)
    int *devkmsg_log = (int *)kallsyms_lookup_name("devkmsg_log");
    if (devkmsg_log) {
        *devkmsg_log = enable ? 1 : 2;
    }

    // 5. Отключение записи дампов при сбоях (kmsg_dump)
    int *always_kmsg_dump = (int *)kallsyms_lookup_name("always_kmsg_dump");
    if (always_kmsg_dump) {
        *always_kmsg_dump = enable ? 1 : 0;
    }
}

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    set_logs_enabled(0);
    return 0;
}

static long logkiller_control0(const char *args, char *__user out_msg, int outlen)
{
    if (args && args[0] == '1') {
        set_logs_enabled(1); // Вернуть логи
    } else {
        set_logs_enabled(0); // Отключить логи
    }
    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    set_logs_enabled(1);
    return 0;
}

KPM_INIT(logkiller_init);
KPM_CTL0(logkiller_control0);
KPM_EXIT(logkiller_exit);
