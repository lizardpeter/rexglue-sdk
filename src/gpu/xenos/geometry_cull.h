#pragma once

namespace rex::gpu {
constexpr unsigned GeometryInputCullDistanceCount(bool user_cull,
                                                  unsigned user_count,
                                                  bool vertex_kill_and) {
  return (user_cull?user_count:0u)+unsigned(vertex_kill_and);
}

// Preconditions: first_plane<plane_count and vertex_count>0.
// Both the SPIR-V builder and the native boolean regression use this fold.
template<class Sample,class All,class Any>
auto GeometryAnyCullPlane(unsigned first_plane,unsigned plane_count,
                          unsigned vertex_count,Sample sample,All all,Any any) {
  auto reduce_plane=[&](unsigned plane) {
    auto result=sample(plane,0u);
    for(unsigned v=1;v<vertex_count;++v)result=all(result,sample(plane,v));
    return result;
  };
  auto result=reduce_plane(first_plane);
  for(unsigned p=first_plane+1;p<plane_count;++p)result=any(result,reduce_plane(p));
  return result;
}
}
