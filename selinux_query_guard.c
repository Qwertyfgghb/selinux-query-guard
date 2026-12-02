#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>
#include <hook.h>

KPM_NAME("logkiller_414");
KPM_VERSION("2.3.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Safe full kernel log killer for Linux 4.14");

static void *orig_vprintk_store = NULL;
static volatile int killer_active = 0;

static void before_vprintk_store(hook_fargs6_t *args, void *udata)
{
    if (killer_active) {
        args->skip_origin = 1;
        args->ret = 0;
    }
}

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = 0;
    }

    int *tracing_on = (int *)kallsyms_lookup_name("tracing_on");
    if (tracing_on) {
        *tracing_on = 0;
    }

    void *target = (void *)kallsyms_lookup_name("vprintk_store");
    if (target) {
        hook_err_t err = hook_wrap6(target, before_vprintk_store, NULL, NULL);
        if (err == HOOK_NO_ERR) {
            orig_vprintk_store = target;
            killer_active = 1;
        }
    }

    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    // 1. Сначала мгновенно отключаем логику перехвата
    killer_active = 0;

    // 2. Даем другим ядрам CPU завершить текущий вызов
    for (volatile int i = 0; i < 1000000; i++);

    // 3. Правильно снимаем обертку hook_unwrap (а не unhook)
    if (orig_vprintk_store) {
        hook_unwrap(orig_vprintk_store, before_vprintk_store, NULL);
        orig_vprintk_store = NULL;
    }

    // Возвращаем стандартный уровень логов при выгрузке
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = 7;
    }

    return 0;
}

KPM_INIT(logkiller_init);
KPM_EXIT(logkiller_exit);
