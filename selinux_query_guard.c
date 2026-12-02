#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>
#include <hook.h>

KPM_NAME("logkiller_414");
KPM_VERSION("3.0.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Safe kernel log killer for Linux 4.14 (Control: 1=ON, 0=OFF)");

static void *orig_vprintk_store = NULL;
static volatile int killer_active = 1;

static void before_vprintk_store(hook_fargs6_t *args, void *udata)
{
    if (killer_active) {
        args->skip_origin = 1;
        args->ret = 0;
    }
}

static void set_log_state(int disable)
{
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = disable ? 0 : 7;
    }

    int *tracing_on = (int *)kallsyms_lookup_name("tracing_on");
    if (tracing_on) {
        *tracing_on = disable ? 0 : 1;
    }
}

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    killer_active = 1;
    set_log_state(1);

    void *target = (void *)kallsyms_lookup_name("vprintk_store");
    if (target) {
        hook_err_t err = hook_wrap6(target, before_vprintk_store, NULL, NULL);
        if (err == HOOK_NO_ERR) {
            orig_vprintk_store = target;
        }
    }

    return 0;
}

// Управление через кнопку Control в APatch (введите "0" чтобы вернуть логи, "1" чтобы выключить)
static long logkiller_control0(const char *args, char *__user out_msg, int outlen)
{
    if (args && args[0] == '0') {
        killer_active = 0;
        set_log_state(0);
    } else {
        killer_active = 1;
        set_log_state(1);
    }
    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    // Запрещаем выгрузку модуля на горячую (-1 = EPERM), чтобы избежать Kernel Panic
    // Для отключения используйте Control -> "0" или перезагрузку
    return -1;
}

KPM_INIT(logkiller_init);
KPM_CTL0(logkiller_control0);
KPM_EXIT(logkiller_exit);
