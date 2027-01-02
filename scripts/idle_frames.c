// macOS arm64. Samples only the calling process. No suspension, signals,
// stack contents, arguments or arbitrary task/address input. Frame chains
// can be truncated by optimization or races. Use a separate diagnostic run.
#include <dlfcn.h>
#include <mach-o/getsect.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/arm/thread_status.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <ptrauth.h>

#define DEPTH 32
typedef struct {
    uint64_t id;
    uint64_t runnable;
    uint64_t offsets[DEPTH];
    char top[80];
} Trace;

static uintptr_t strip(uintptr_t pc) {
    return (uintptr_t)ptrauth_strip((void *)pc, ptrauth_key_return_address);
}

static void unwind(Trace *trace, thread_t thread, uintptr_t base, uintptr_t end) {
    arm_thread_state64_t state;
    mach_msg_type_number_t n = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, &n)) return;
    uintptr_t pc = arm_thread_state64_get_pc(state);
    uintptr_t fp = arm_thread_state64_get_fp(state);
    uintptr_t sp = arm_thread_state64_get_sp(state);
    for (int i = 0; i < DEPTH; ++i) {
        if (pc >= base && pc < end) {
            trace->offsets[i] = pc - base;
        } else if (!i) {
            Dl_info info;
            if (dladdr((void *)pc, &info) && info.dli_sname)
                strlcpy(trace->top, info.dli_sname, sizeof trace->top);
        }
        if (!fp || fp < sp || fp-sp > 8388608 || (fp & 15)) break;
        struct { uintptr_t prev, lr; } frame;
        mach_vm_size_t size = 0;
        if (mach_vm_read_overwrite(mach_task_self(), fp, sizeof frame,
                             (mach_vm_address_t)&frame, &size) || size != sizeof frame) break;
        pc = strip(frame.lr);
        if (!pc || frame.prev <= fp) break;
        fp = frame.prev;
    }
}

int collect_traces(Trace *out, int capacity, void *library_function) {
    Dl_info library;
    thread_act_array_t list;
    mach_msg_type_number_t count;
    if (!dladdr(library_function, &library) ||
        task_threads(mach_task_self(), &list, &count)) return -1;
    unsigned long size = 0;
    const uint8_t *text = getsectiondata(library.dli_fbase, "__TEXT", "__text", &size);
    uintptr_t end = (uintptr_t)text + size;
    thread_t me = pthread_mach_thread_np(pthread_self());
    int k = 0;
    for (unsigned i = 0; i < count; i++) {
        thread_identifier_info_data_t id;
        mach_msg_type_number_t n = THREAD_IDENTIFIER_INFO_COUNT;
        if (me != list[i] && k < capacity &&
            !thread_info(list[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&id, &n)) {
            Trace *trace = &out[k++];
            memset(trace, 0, sizeof *trace);
            thread_basic_info_data_t state;
            mach_msg_type_number_t basic = THREAD_BASIC_INFO_COUNT;
            // Adjacent samples are not atomic. Never present this as time on CPU.
            trace->runnable = !thread_info(list[i], THREAD_BASIC_INFO,
                                          (thread_info_t)&state, &basic)
                && state.run_state == TH_STATE_RUNNING;
            trace->id = id.thread_handle;  // PROC_PIDLISTTHREADS
            unwind(trace, list[i], (uintptr_t)library.dli_fbase, end);
        }
        mach_port_deallocate(mach_task_self(), list[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_t));
    return k;
}
