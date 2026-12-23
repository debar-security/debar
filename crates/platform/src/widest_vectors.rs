pub trait VectorWork {
    type Outcome;

    fn done(self) -> Self::Outcome;
}

#[inline]
pub fn with_the_widest_vectors<Work: VectorWork>(work: Work) -> Work::Outcome {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the processor was asked on the line above and has AVX2, the one feature
        // `with_avx2` is compiled for beyond those every x86_64 processor has.
        return unsafe { with_avx2(work) };
    }
    work.done()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn with_avx2<Work: VectorWork>(work: Work) -> Work::Outcome {
    work.done()
}
