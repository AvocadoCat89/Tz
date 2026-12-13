module Monitoring where

import Model (Metric(..))

data Deviation = Above | Below | Absolute deriving (Eq, Show)

data Rule = Rule
    { metric :: Metric
    , measure :: String
    , unit :: String
    , reference :: Double
    , comparison :: Deviation
    , tolerance :: Double
    , criticalTolerance :: Double
    , seconds :: Int
    } deriving (Eq, Show)

data Level = Normal | Warning | Critical deriving (Eq, Ord, Show)

ruleFor :: Metric -> Rule
ruleFor item = case item of
    TrackError -> hi "Поперечное отклонение от заданной траектории по координатам" "м" 8 20
    AltitudeError -> hi "Модуль отклонения высоты от задания" "м" 5 15
    GroundSpeedError -> hi "Модуль отклонения путевой скорости" "м/с" 2 5
    AirSpeedError -> hi "Модуль отклонения воздушной скорости" "м/с" 2 5
    CourseError -> hi "Кратчайшая угловая разность курса" "°" 10 25
    PitchError -> hi "Модуль отклонения тангажа" "°" 8 18
    RollError -> hi "Модуль отклонения крена" "°" 8 18
    YawError -> hi "Модуль отклонения рыскания" "°" 12 30
    SatelliteCount -> lo "Число видимых спутников" "ед." 10 3 6
    GnssQuality -> lo "Индекс качества решения GNSS" "%" 90 20 45
    GnssInvalid -> discrete "Решение GPS/ГЛОНАСС недостоверно (0/1)"
    Charge -> lo "Уровень заряда аккумулятора" "%" 50 25 38
    Supply -> make "Отклонение напряжения шины от номинала" "В" 24 Absolute 1.2 2.8 3
    Cell -> lo "Минимальное напряжение ячейки аккумулятора" "В" 3.9 0.3 0.6
    Current -> hi "Потребление тока" "А" 12 18
    Power -> hi "Потребляемая мощность" "Вт" 280 380
    Endurance -> lo "Расчётный остаток времени полёта" "мин" 12 6 9
    MotorTemp -> hi "Максимальная температура двигателей" "°C" 70 90
    EscTemp -> hi "Максимальная температура регуляторов ESC" "°C" 65 85
    CpuTemp -> hi "Температура полётного контроллера / процессора" "°C" 65 85
    Load -> hi "Нагрузка на вычислитель" "%" 75 92
    ModeMismatch -> discrete "Режим автопилота отличается от заданного (0/1)"
    Warnings -> hi "Активные предупреждения контролируемой подсистемы" "ед." 0 2
    CameraAngleError -> hi "Модуль отклонения угла камеры" "°" 5 15
    CameraZoomError -> hi "Модуль отклонения кратности зума" "крат" 0.5 1.5
    PayloadFault -> discrete "Отказ видеонагрузки по диагностике (0/1)"
    VideoMissing -> make "Нет ожидаемого видеокадра (0/1)" "флаг" 0 Above 0 0.5 3
    CameraHeartbeatMissing -> make "Нет пакета состояния видеомодуля (0/1)" "флаг" 0 Above 0 0.5 3
    CameraCurrent -> lo "Ток видеомодуля при включённом питании" "А" 0.5 0.2 0.35
    CameraTrip -> discrete "Сработала токовая защита видеомодуля (0/1)"
    LatitudeError -> hi "Отклонение широты от задания по оси север–юг" "м" 8 20
    LongitudeError -> hi "Отклонение долготы от задания по оси запад–восток" "м" 8 20
    ChargeDrop -> hi "Скорость падения заряда АКБ" "п. п./с" 1 3
    PacketLoss -> hi "Потери пакетов за секунду" "%" 10 35
    PriorityLoss -> hi "Потери приоритетных пакетов за секунду" "%" 5 25
    Delay -> hi "Задержка доставки сообщений" "мс" 150 500
    Integrity -> hi "Нарушения контроля целостности за секунду" "ед." 0 3
    Exposure -> hi "Нарушения политики защиты данных по журналу" "ед." 0 2
    SensorDelta -> hi "Разность показаний основного и резервного источников" "%" 10 25
    IdentityConflict -> hi "Несопоставленные или конфликтующие идентификаторы" "ед." 0 3
    NeighborMismatch -> hi "Расхождение проверенных и заявленных соседств" "ед." 0 4
    CommandAge -> hi "Давность последней подтверждённой команды или плана" "с" 2 5
    Separation -> lo "Минимальная подтверждённая дистанция до соседа" "м" 20 5 12
    PortSupply -> make "Напряжение питания USB-порта при активной цепи" "В" 5 Above 0.45 0.9 1
  where
    make name u target dir warn critical n = Rule item name u target dir warn critical n
    hi name u warn critical = make name u 0 Above warn critical 3
    lo name u target warn critical = make name u target Below warn critical 3
    discrete name = make name "флаг" 0 Above 0 0.5 1

