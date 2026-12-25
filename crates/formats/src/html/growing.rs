const LEAST_GROWTH: usize = 64;
const PART_ADDED_WHEN_FULL: usize = 8;

pub fn grown_for<T>(list: &mut Vec<T>, more: usize) {
    let free = list.capacity().saturating_sub(list.len());
    if free < more {
        let growth = (list.len() / PART_ADDED_WHEN_FULL)
            .max(more)
            .max(LEAST_GROWTH);
        list.reserve_exact(growth);
    }
}

pub fn pushed<T>(list: &mut Vec<T>, item: T) {
    grown_for(list, 1);
    list.push(item);
}
