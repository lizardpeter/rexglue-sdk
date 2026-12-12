#include "kernel/test_access.h"

#include "kernel/dispatcher.h"
#include "kernel/module_registry.h"
#include "kernel/title_state.h"

namespace rex::kernel {

GuestAddressSpace& GetAddressSpace(TitleRuntime& runtime) {
  return *StateOf(runtime).GetAddressSpace();
}

FunctionDispatcher& GetFunctionDispatcher(TitleRuntime& runtime) {
  return *StateOf(runtime).GetFunctionDispatcher();
}

void SetExecutableModule(TitleRuntime& runtime, u32 module) {
  static_cast<ModuleRegistry&>(StateOf(runtime).GetModuleRegistry()).SetExecutable(module);
}

void StartDPCQueue(TitleRuntime& runtime) {
  static_cast<Dispatcher&>(StateOf(runtime).GetDPCQueue()).Start();
}

}  // namespace rex::kernel
