//! `slices.SortFunc` of Go (pdqsort).  It is not stable, so the order of equal
//! elements is only the same as in Go with the same algorithm.

use std::cmp::Ordering;

const MAX_INSERTION: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hint {
    Unknown,
    Increasing,
    Decreasing,
}

/// Sorts `data` in the order of Go's `slices.SortFunc`.
pub(crate) fn sort_by<T>(data: &mut [T], cmp: impl Fn(&T, &T) -> Ordering) {
    let len = data.len();
    let limit = (usize::BITS - len.leading_zeros()) as usize;
    pdqsort(data, 0, len, limit, &|a, b| cmp(a, b) == Ordering::Less);
}

type Less<'a, T> = dyn Fn(&T, &T) -> bool + 'a;

fn insertion_sort<T>(d: &mut [T], a: usize, b: usize, less: &Less<'_, T>) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && less(&d[j], &d[j - 1]) {
            d.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn sift_down<T>(d: &mut [T], lo: usize, hi: usize, first: usize, less: &Less<'_, T>) {
    let mut root = lo;
    loop {
        let mut child = 2 * root + 1;
        if child >= hi {
            break;
        }
        if child + 1 < hi && less(&d[first + child], &d[first + child + 1]) {
            child += 1;
        }
        if !less(&d[first + root], &d[first + child]) {
            return;
        }
        d.swap(first + root, first + child);
        root = child;
    }
}

fn heap_sort<T>(d: &mut [T], a: usize, b: usize, less: &Less<'_, T>) {
    let hi = b - a;
    for i in (0..=(hi.saturating_sub(1)) / 2).rev() {
        sift_down(d, i, hi, a, less);
    }
    for i in (0..hi).rev() {
        d.swap(a, a + i);
        sift_down(d, 0, i, a, less);
    }
}

fn pdqsort<T>(d: &mut [T], mut a: usize, mut b: usize, mut limit: usize, less: &Less<'_, T>) {
    let mut was_balanced = true;
    let mut was_partitioned = true;

    loop {
        let length = b - a;
        if length <= MAX_INSERTION {
            insertion_sort(d, a, b, less);
            return;
        }
        if limit == 0 {
            heap_sort(d, a, b, less);
            return;
        }
        if !was_balanced {
            break_patterns(d, a, b);
            limit -= 1;
        }

        let (mut pivot, mut hint) = choose_pivot(d, a, b, less);
        if hint == Hint::Decreasing {
            d[a..b].reverse();
            pivot = (b - 1) - (pivot - a);
            hint = Hint::Increasing;
        }

        if was_balanced
            && was_partitioned
            && hint == Hint::Increasing
            && partial_insertion_sort(d, a, b, less)
        {
            return;
        }

        if a > 0 && !less(&d[a - 1], &d[pivot]) {
            a = partition_equal(d, a, b, pivot, less);
            continue;
        }

        let (mid, already_partitioned) = partition(d, a, b, pivot, less);
        was_partitioned = already_partitioned;

        let (left_len, right_len) = (mid - a, b - mid);
        let balance_threshold = length / 8;
        if left_len < right_len {
            was_balanced = left_len >= balance_threshold;
            pdqsort(d, a, mid, limit, less);
            a = mid + 1;
        } else {
            was_balanced = right_len >= balance_threshold;
            pdqsort(d, mid + 1, b, limit, less);
            b = mid;
        }
    }
}

fn partition<T>(
    d: &mut [T],
    a: usize,
    b: usize,
    pivot: usize,
    less: &Less<'_, T>,
) -> (usize, bool) {
    d.swap(a, pivot);
    let (mut i, mut j) = (a + 1, b - 1);

    while i <= j && less(&d[i], &d[a]) {
        i += 1;
    }
    while i <= j && !less(&d[j], &d[a]) {
        j -= 1;
    }
    if i > j {
        d.swap(j, a);
        return (j, true);
    }
    d.swap(i, j);
    i += 1;
    j -= 1;

    loop {
        while i <= j && less(&d[i], &d[a]) {
            i += 1;
        }
        while i <= j && !less(&d[j], &d[a]) {
            j -= 1;
        }
        if i > j {
            break;
        }
        d.swap(i, j);
        i += 1;
        j -= 1;
    }
    d.swap(j, a);

    (j, false)
}

fn partition_equal<T>(
    d: &mut [T],
    a: usize,
    b: usize,
    pivot: usize,
    less: &Less<'_, T>,
) -> usize {
    d.swap(a, pivot);
    let (mut i, mut j) = (a + 1, b - 1);

    loop {
        while i <= j && !less(&d[a], &d[i]) {
            i += 1;
        }
        while i <= j && less(&d[a], &d[j]) {
            j -= 1;
        }
        if i > j {
            break;
        }
        d.swap(i, j);
        i += 1;
        j -= 1;
    }

    i
}

fn partial_insertion_sort<T>(d: &mut [T], a: usize, b: usize, less: &Less<'_, T>) -> bool {
    const MAX_STEPS: usize = 5;
    const SHORTEST_SHIFTING: usize = 50;

    let mut i = a + 1;
    for _ in 0..MAX_STEPS {
        while i < b && !less(&d[i], &d[i - 1]) {
            i += 1;
        }
        if i == b {
            return true;
        }
        if b - a < SHORTEST_SHIFTING {
            return false;
        }

        d.swap(i, i - 1);

        if i - a >= 2 {
            let mut j = i - 1;
            while j >= 1 && less(&d[j], &d[j - 1]) {
                d.swap(j, j - 1);
                j -= 1;
            }
        }
        if b - i >= 2 {
            let mut j = i + 1;
            while j < b && less(&d[j], &d[j - 1]) {
                d.swap(j, j - 1);
                j += 1;
            }
        }
    }

    false
}

fn break_patterns<T>(d: &mut [T], a: usize, b: usize) {
    let length = b - a;
    if length >= 8 {
        let mut random = length as u64;
        let modulus = 1usize << (usize::BITS - length.leading_zeros());

        let first = a + (length / 4) * 2 - 1;
        for idx in first..=first + 2 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut other = (random as usize) & (modulus - 1);
            if other >= length {
                other -= length;
            }
            d.swap(idx, a + other);
        }
    }
}

fn choose_pivot<T>(d: &[T], a: usize, b: usize, less: &Less<'_, T>) -> (usize, Hint) {
    const SHORTEST_NINTHER: usize = 50;
    const MAX_SWAPS: usize = 4 * 3;

    let l = b - a;
    let mut swaps = 0;
    let mut i = a + l / 4;
    let mut j = a + l / 4 * 2;
    let mut k = a + l / 4 * 3;

    if l >= 8 {
        if l >= SHORTEST_NINTHER {
            i = median(d, i - 1, i, i + 1, &mut swaps, less);
            j = median(d, j - 1, j, j + 1, &mut swaps, less);
            k = median(d, k - 1, k, k + 1, &mut swaps, less);
        }
        j = median(d, i, j, k, &mut swaps, less);
    }

    let hint = match swaps {
        0 => Hint::Increasing,
        MAX_SWAPS => Hint::Decreasing,
        _ => Hint::Unknown,
    };

    (j, hint)
}

fn order2<T>(
    d: &[T],
    a: usize,
    b: usize,
    swaps: &mut usize,
    less: &Less<'_, T>,
) -> (usize, usize) {
    if less(&d[b], &d[a]) {
        *swaps += 1;
        (b, a)
    } else {
        (a, b)
    }
}

fn median<T>(
    d: &[T],
    a: usize,
    b: usize,
    c: usize,
    swaps: &mut usize,
    less: &Less<'_, T>,
) -> usize {
    let (a, b) = order2(d, a, b, swaps, less);
    let (b, _) = order2(d, b, c, swaps, less);
    let (_, b) = order2(d, a, b, swaps, less);

    b
}
