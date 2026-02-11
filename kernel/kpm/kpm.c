/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2025 Liankong (xhsw.new@outlook.com). All Rights Reserved.
 * 本代码由GPL-2授权
 * 
 * 适配KernelSU的KPM 内核模块加载器兼容实现
 * 
 * 集成了 ELF 解析、内存布局、符号处理、重定位（支持 ARM64 重定位类型）
 * 并参照KernelPatch的标准KPM格式实现加载和控制
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/kernfs.h>
#include <linux/file.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/elf.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <asm/elf.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <asm/cacheflush.h>
#include <linux/module.h>
#include <linux/set_memory.h>
#include <linux/export.h>
#include <linux/slab.h>
#include <asm/insn.h>
#include <linux/kprobes.h>
#include <linux/stacktrace.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0) && defined(CONFIG_MODULES)
#include <linux/moduleloader.h>
#endif
#include "kpm.h"
#include "compact.h"

#define KPM_NAME_LEN 32
#define KPM_ARGS_LEN 1024

#ifndef NO_OPTIMIZE
#if defined(__GNUC__) && !defined(__clang__)
#define NO_OPTIMIZE __attribute__((optimize("O0")))
#elif defined(__clang__)
#define NO_OPTIMIZE __attribute__((optnone))
#else
#define NO_OPTIMIZE
#endif
#endif

noinline NO_OPTIMIZE void sukisu_kpm_load_module_path(const char *path,
                                                      const char *args,
                                                      void *ptr, int *result)
{
    pr_info("kpm: Stub function called (sukisu_kpm_load_module_path). "
            "path=%s args=%s ptr=%p\n",
            path, args, ptr);

    __asm__ volatile("nop");
}
EXPORT_SYMBOL(sukisu_kpm_load_module_path);

noinline NO_OPTIMIZE void sukisu_kpm_unload_module(const char *name, void *ptr,
                                                   int *result)
{
    pr_info("kpm: Stub function called (sukisu_kpm_unload_module). "
            "name=%s ptr=%p\n",
            name, ptr);

    __asm__ volatile("nop");
}
EXPORT_SYMBOL(sukisu_kpm_unload_module);

noinline NO_OPTIMIZE void sukisu_kpm_num(int *result)
{
    pr_info("kpm: Stub function called (sukisu_kpm_num).\n");

    __asm__ volatile("nop");
}
EXPORT_SYMBOL(sukisu_kpm_num);

noinline NO_OPTIMIZE void sukisu_kpm_info(const char *name, char *buf,
                                          int bufferSize, int *size)
{
    pr_info("kpm: Stub function called (sukisu_kpm_info). "
            "name=%s buffer=%p\n",
            name, buf);

    __asm__ volatile("nop");
}
EXPORT_SYMBOL(sukisu_kpm_info);

noinline NO_OPTIMIZE void sukisu_kpm_list(void *out, int bufferSize,
                                          int *result)
{
    pr_info("kpm: Stub function called (sukisu_kpm_list). "
            "buffer=%p size=%d\n",
            out, bufferSize);
}
EXPORT_SYMBOL(sukisu_kpm_list);

noinline NO_OPTIMIZE void sukisu_kpm_control(const char *name, const char *args,
                                             long arg_len, int *result)
{
    pr_info("kpm: Stub function called (sukisu_kpm_control). "
            "name=%p args=%p arg_len=%ld\n",
            name, args, arg_len);

    __asm__ volatile("nop");
}
EXPORT_SYMBOL(sukisu_kpm_control);

noinline NO_OPTIMIZE void sukisu_kpm_version(char *buf, int bufferSize)
{
    pr_info("kpm: Stub function called (sukisu_kpm_version). "
            "buffer=%p\n",
            buf);
}
EXPORT_SYMBOL(sukisu_kpm_version);

noinline int sukisu_handle_kpm(unsigned long control_code, unsigned long arg1,
                               unsigned long arg2, unsigned long result_code)
{
    int res = -1;
    
    if (control_code == SUKISU_KPM_LOAD) {
        char kernel_load_path[256] = {0};
        char kernel_args_buffer[256] = {0};

        if (arg1 == 0) {
            res = -EINVAL;
            goto exit;
        }

        if (strncpy_from_user(kernel_load_path, (const char __user *)arg1, 
                              sizeof(kernel_load_path) - 1) < 0) {
            goto invalid_arg;
        }

        if (arg2 != 0) {
            strncpy_from_user(kernel_args_buffer, (const char __user *)arg2,
                            sizeof(kernel_args_buffer) - 1);
        }

        sukisu_kpm_load_module_path(kernel_load_path,
                                    kernel_args_buffer, NULL,
                                    &res);
    } else if (control_code == SUKISU_KPM_UNLOAD) {
        char kernel_name_buffer[256] = {0};

        if (arg1 == 0) {
            res = -EINVAL;
            goto exit;
        }

        if (strncpy_from_user(kernel_name_buffer, (const char __user *)arg1,
                              sizeof(kernel_name_buffer) - 1) < 0) {
            goto invalid_arg;
        }

        sukisu_kpm_unload_module(kernel_name_buffer, NULL, &res);
    } else if (control_code == SUKISU_KPM_NUM) {
        sukisu_kpm_num(&res);
    } else if (control_code == SUKISU_KPM_INFO) {
        char kernel_name_buffer[256] = {0};
        char buf[256] = {0};
        int size = 0;

        if (arg1 == 0 || arg2 == 0) {
            res = -EINVAL;
            goto exit;
        }

        if (strncpy_from_user(kernel_name_buffer, (const char __user *)arg1,
                              sizeof(kernel_name_buffer) - 1) < 0) {
            goto invalid_arg;
        }

        sukisu_kpm_info(kernel_name_buffer, buf,
                        sizeof(buf), &size);

        if (size <= 0) {
            res = -EINVAL;
            goto exit;
        }

        if (copy_to_user((void __user *)arg2, buf, min(size, (int)sizeof(buf))) != 0) {
            pr_err("kpm: Copy to user failed.\n");
            res = -EFAULT;
            goto exit;
        }
        res = 0;

    } else if (control_code == SUKISU_KPM_LIST) {
        char buf[1024] = {0};
        int len = (int)arg2;
        int list_result = 0;

        if (len <= 0 || len > sizeof(buf)) {
            res = -EINVAL;
            goto exit;
        }

        sukisu_kpm_list(buf, sizeof(buf), &list_result);

        if (list_result < 0) {
            res = list_result;
            goto exit;
        }

        if (list_result > len) {
            res = -ENOBUFS;
            goto exit;
        }

        if (copy_to_user((void __user *)arg1, buf, list_result) != 0) {
            pr_err("kpm: Copy to user failed.\n");
            res = -EFAULT;
            goto exit;
        }
        res = list_result;

    } else if (control_code == SUKISU_KPM_CONTROL) {
        char kpm_name[KPM_NAME_LEN] = { 0 };
        char kpm_args[KPM_ARGS_LEN] = { 0 };

        if (arg1 == 0) {
            res = -EINVAL;
            goto exit;
        }

        long name_len = strncpy_from_user(
            kpm_name, (const char __user *)arg1, sizeof(kpm_name) - 1);
        if (name_len <= 0) {
            res = -EINVAL;
            goto exit;
        }

        long arg_len = 0;
        if (arg2 != 0) {
            arg_len = strncpy_from_user(
                kpm_args, (const char __user *)arg2, sizeof(kpm_args) - 1);
        }

        sukisu_kpm_control(kpm_name, kpm_args,
                           arg_len, &res);

    } else if (control_code == SUKISU_KPM_VERSION) {
        char buffer[256] = { 0 };
        unsigned int outlen = (unsigned int)arg2;

        sukisu_kpm_version(buffer, sizeof(buffer));

        int len = strlen(buffer);
        if (len >= outlen)
            len = outlen - 1;

        if (len < 0) len = 0;

        if (copy_to_user((void __user *)arg1, buffer, len + 1) != 0) {
            pr_err("kpm: Copy to user failed.\n");
            res = -EFAULT;
            goto exit;
        }
        res = 0;
    }

exit:
    if (copy_to_user((void __user *)result_code, &res, sizeof(res)) != 0)
        pr_err("kpm: Copy result to user failed.\n");

    return 0;

invalid_arg:
    pr_err("kpm: invalid pointer detected! arg1: %px arg2: %px\n", 
           (void *)arg1, (void *)arg2);
    res = -EFAULT;
    goto exit;
}
EXPORT_SYMBOL(sukisu_handle_kpm);

int sukisu_is_kpm_control_code(unsigned long control_code)
{
    return (control_code >= CMD_KPM_CONTROL &&
            control_code <= CMD_KPM_CONTROL_MAX) ? 1 : 0;
}

int do_kpm(void __user *arg)
{
    struct ksu_kpm_cmd cmd;

    if (!arg) {
        pr_err("kpm: NULL argument\n");
        return -EINVAL;
    }

    if (copy_from_user(&cmd, arg, sizeof(cmd))) {
        pr_err("kpm: copy_from_user failed\n");
        return -EFAULT;
    }

    // control_code 和 result_code 是值类型，不需要 access_ok 检查
    // 直接传递给 sukisu_handle_kpm

    return sukisu_handle_kpm(cmd.control_code, cmd.arg1, cmd.arg2,
                             cmd.result_code);
}
