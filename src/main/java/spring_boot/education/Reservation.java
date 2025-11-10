package spring_boot.education;

import java.time.LocalDate;

public record Reservation(
        Long Id,
        Long userId,
        Long roomId,
        LocalDate startDate,
        LocalDate endDate,
        ReservationStatus status
) {

}
