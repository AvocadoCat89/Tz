module Flight where

import Model
import Monitoring

data FlightEnd = FlightEnd
    { flightText :: String
    , flightState :: SystemState
    , flightSeverity :: Severity
    } deriving (Eq, Show)

data FlightSpec = FlightSpec
    { initialMetric :: Metric
    , recoveryMetric :: Metric
    , containmentMetric :: Metric
    , restoredText :: String
    , limitedEnd :: FlightEnd
    , unresolved :: Unresolved
    } deriving (Eq, Show)

-- У некоторых воздействий отказ касается защиты данных. Для них состояние
-- полёта фиксируется одним исходом. В остальных случаях показание бортового
-- журнала различает два исхода при неудаче защитных мер.
data Unresolved = Fixed FlightEnd | Verified Metric FlightEnd FlightEnd
    deriving (Eq, Show)

finalMetric :: FlightSpec -> Maybe Metric
finalMetric spec = case unresolved spec of
    Fixed _ -> Nothing
    Verified key _ _ -> Just key

flightFor :: Int -> Maybe FlightSpec
flightFor number = lookup number flights

flightMetrics :: FlightSpec -> [Metric]
flightMetrics spec = [initialMetric spec, recoveryMetric spec, containmentMetric spec]
    ++ maybe [] pure (finalMetric spec)

-- Состояния разделяют доступность бортового управления и связь с НСУ.
-- Нарушение конфиденциальности сохраняется в последнем поле при штатном полёте.
dataExposed, localMission, localAbort, controlledAbort, uncertainNavigation, uncertainControl :: SystemState
dataExposed = SystemState True True True True False
localMission = SystemState True True False True False
localAbort = SystemState False True False True False
controlledAbort = SystemState False True True True False
uncertainNavigation = SystemState False True True False False
uncertainControl = SystemState False False True True False

flight :: SystemState -> Severity -> String -> FlightEnd
flight state severity name = FlightEnd name state severity

-- После управляемой реакции отмечается достигнутое состояние, например
-- переход в режим возврата. Завершение посадки требует отдельной регистрации.
limited :: String -> FlightEnd
limited = flight controlledAbort Major

isolated :: String -> FlightEnd
isolated = flight localAbort Major

locallyRunning :: String -> FlightEnd
locallyRunning = flight localMission Major

exposed :: String -> FlightEnd
exposed = flight dataExposed Hazardous

abort :: String -> FlightEnd
abort = flight controlledAbort Hazardous

navLost :: String -> FlightEnd
navLost = flight uncertainNavigation Hazardous

controlLost :: String -> FlightEnd
controlLost = flight uncertainControl Catastrophic

-- Правила задаются по отдельности для исходного нарушения, парирования и
-- ограничения. Последний ряд поступает из бортового журнала или независимого
-- канала наблюдения. При потере наземной связи он доступен при разборе опыта.
flights :: [(Int, FlightSpec)]
flights =
    [ (2, FlightSpec PacketLoss CommandAge TrackError
        "принимает свежие команды по резервному радиоканалу и продолжает задание"
        (isolated "перешёл на инерциальный возврат, штатный канал не восстановлен")
        (Verified CommandAge
            (locallyRunning "выполняет локальный план при прерывистой доставке команд НСУ")
            (isolated "перешёл в автономное удержание, свежих команд НСУ нет")))
    , (3, FlightSpec Integrity TrackError RollError
        "перешёл на резервный пульт, удержал траекторию и продолжает задание"
        (limited "перешёл в безопасное зависание после блокировки команд с пульта")
        (Verified TrackError
            (abort "прекратил задание из-за недостоверных команд, отклонение пока допустимо")
            (controlLost "вышел за допустимый коридор при нарушенном управлении с пульта")))
    , (4, FlightSpec Exposure PayloadFault Exposure
        "продолжает задание после перехода оператора на защищённый вывод"
        (exposed "сохраняет штатный полёт, оператор прекратил вывод чувствительных данных")
        (Fixed (exposed "сохраняет управляемый полёт, конфиденциальность отображавшихся данных нарушена")))
    , (5, FlightSpec Supply CommandAge TrackError
        "продолжает задание, резерв питания НСУ восстановил доставку команд"
        (isolated "перешёл на автономный возврат, связь с отключённой НСУ не восстановлена")
        (Verified CommandAge
            (locallyRunning "удерживает исходный локальный план, команды от отключённой НСУ прерывисты")
            (isolated "приостановил задание, действительной команды НСУ нет, доступен бортовой режим удержания")))
    , (6, FlightSpec Integrity CommandAge ModeMismatch
        "вновь принимает подтверждённые команды штатной сессии и продолжает задание"
        (locallyRunning "выполняет локальный план после прекращения приёма команд прежней сессии")
        (Verified ModeMismatch
            (abort "перешёл в удержание при неподтверждённой последовательности команд")
            (controlLost "не подтверждает заданный режим после принятия недостоверной команды")))
    , (7, FlightSpec Integrity TrackError AltitudeError
        "продолжает задание по проверенной локальной карте при согласованной траектории"
        (limited "удерживает безопасную высоту по независимому измерению, картографический маршрут прерван")
        (Verified TrackError
            (abort "приостановил маршрут, доверие к карте не восстановлено, выход за коридор не подтверждён")
            (navLost "отклонился от допустимого коридора по независимой проверке, навигационное задание прекращено")))
    , (8, FlightSpec Integrity CommandAge Delay
        "продолжает задание после изоляции процесса НСУ и восстановления команд"
        (limited "передан резервному посту, прежняя сессия НСУ прекращена")
        (Verified CommandAge
            (locallyRunning "временно выполняет локально сохранённый план, управление с основной НСУ недостоверно")
            (isolated "вышел из режима штатного задания, подтверждённые команды от постов управления устарели")))
    , (9, FlightSpec Integrity TrackError CourseError
        "продолжает задание после перехода на проверенное ПО НСУ и сверки курса"
        (isolated "перешёл на автономный возврат после отклонения команд основной НСУ")
        (Verified CourseError
            (abort "удерживает курс, выполнение задания приостановлено из-за недостоверных команд НСУ")
            (controlLost "отклонился от заданного курса после нарушения работы программного контура НСУ")))
    , (10, FlightSpec Integrity CourseError TrackError
        "отклонил конфликтующую команду, удержал курс и возобновил задание"
        (limited "перешёл на режим посадки в назначенной зоне по ограничению полётного коридора")
        (Verified TrackError
            (abort "приостановил задание после некорректной команды, остаётся в допустимом коридоре")
            (controlLost "покинул допустимый коридор после некорректной команды, штатное управление нарушено")))
    , (11, FlightSpec Exposure Integrity Exposure
        "продолжает задание с восстановленной защитой обмена телеметрией"
        (exposed "сохраняет полёт в режиме сокращённой передачи телеметрии")
        (Fixed (exposed "продолжает полёт с работающими каналами управления, часть полётных сведений раскрыта")))
    , (12, FlightSpec SensorDelta Integrity AltitudeError
        "продолжает задание, оператор получает согласованную телеметрию из резервного канала"
        (isolated "перешёл на автономный возврат при недостоверной телеметрии основной НСУ")
        (Verified SensorDelta
            (locallyRunning "временно продолжает локальное задание, основной поток телеметрии требует сверки")
            (isolated "прекратил штатное задание при сохраняющемся расхождении основного и резервного измерений")))
    , (13, FlightSpec Exposure CameraZoomError PayloadFault
        "ведёт наблюдение и выполняет задание по защищённому видеоканалу"
        (limited "перешёл на бортовую запись, задание с прямой трансляцией прекращено")
        (Fixed (exposed "продолжает управляемый полёт, конфиденциальность видеоматериалов нарушена")))
    , (14, FlightSpec PacketLoss Delay CameraAngleError
        "удерживает полёт по приборам, доставка необходимого потока восстановлена"
        (limited "вышел из зоны помех по маршруту возврата, оперативное наблюдение завершено")
        (Verified PacketLoss
            (locallyRunning "выполняет полётную часть задачи при прерывистой доставке видео")
            (abort "прекратил задачу оперативного наблюдения из-за неприемлемых потерь видеопакетов, управление сохранено")))
    , (15, FlightSpec GnssQuality TrackError AltitudeError
        "продолжает задание после перехода на независимую навигацию и сверки траектории"
        (limited "перешёл на аварийную посадку, основная спутниковая навигация недоступна")
        (Verified TrackError
            (abort "удерживает допустимую траекторию по независимой оценке, штатный маршрут прерван")
            (navLost "вышел за пределы полётного коридора при ненадёжной навигации, задание прервано")))
    , (16, FlightSpec Integrity ModeMismatch MotorTemp
        "перешёл на проверенный контроллер с подтверждённым режимом полёта и возобновил задание"
        (limited "перешёл на аварийный режим снижения, штатное задание прекращено")
        (Verified ModeMismatch
            (abort "удерживает подтверждённый режим, продолжение задания запрещено из-за состояния контроллера")
            (controlLost "бортовой контроллер не подтверждает заданный режим, штатные команды недоступны")))
    , (18, FlightSpec SensorDelta TrackError AltitudeError
        "сохранил траекторию после изоляции спутниковых данных и продолжает задание"
        (limited "перешёл к безопасному снижению по резервным датчикам")
        (Verified TrackError
            (abort "зафиксировал недостоверность навигации и приостановил маршрут в пределах коридора")
            (navLost "вышел из заданного коридора при сохраняющемся рассогласовании навигации")))
    , (19, FlightSpec SensorDelta RollError PitchError
        "изолировал отказавший канал датчиков, восстановил стабилизацию и продолжает задание"
        (limited "перешёл к аварийной посадке по резервным данным датчиков")
        (Verified RollError
            (abort "удерживает допустимый крен, задание прервано из-за недостоверных датчиков")
            (controlLost "крен устойчиво вышел за критический допуск, штатная стабилизация не подтверждена")))
    , (20, FlightSpec Exposure ModeMismatch TrackError
        "выполняет локальный маршрут, допустимый режим излучения подтверждён"
        (limited "перешёл на защитный маршрут после раскрытия местоположения")
        (Fixed (exposed "сохраняет полёт по заданию, конфиденциальность собственного местоположения нарушена")))
    , (21, FlightSpec Exposure Integrity Endurance
        "продолжает задание после восстановления защиты передаваемых полётных данных"
        (limited "перешёл на досрочный возврат после раскрытия полётных данных при достаточном резерве времени")
        (Fixed (exposed "продолжает управляемый полёт при раскрытии части или всего потока полётных данных")))
    , (22, FlightSpec IdentityConflict IdentityConflict TrackError
        "продолжает задание после восстановления достоверной удалённой идентификации"
        (limited "сохраняет управляемый полёт при отключённой подсистеме Remote ID, исходный режим задания прерван")
        (Verified IdentityConflict
            (flight dataExposed Major "выполняет пилотирование в допустимом режиме, идентификация требует сверки")
            (abort "перешёл в ожидание разрешения на продолжение задания из-за устойчивого конфликта идентификации")))
    , (23, FlightSpec IdentityConflict NeighborMismatch CommandAge
        "продолжает согласованное групповое задание после исключения неподтверждённых участников"
        (isolated "перешёл на автономный возврат после прекращения групповой координации")
        (Verified CommandAge
            (locallyRunning "продолжает последний подтверждённый этап, новые назначения роя недостоверны")
            (isolated "приостановил групповое задание, подтверждённый групповой план устарел")))
    , (24, FlightSpec PacketLoss CommandAge PriorityLoss
        "продолжает групповое задание после восстановления доставки команд по резервному маршруту"
        (locallyRunning "выполняет локальную задачу при разрыве связности сегмента роя")
        (Verified CommandAge
            (locallyRunning "выполняет последний подтверждённый план, доставка через ретранслятор неполна")
            (isolated "приостановил групповую задачу после утраты свежих подтверждённых команд")))
    , (25, FlightSpec PriorityLoss PriorityLoss Delay
        "продолжает согласованное задание после восстановления доставки приоритетных пакетов"
        (locallyRunning "снизил скорость и выполняет подтверждённую часть задачи по резервному каналу")
        (Verified CommandAge
            (locallyRunning "выполняет последний подтверждённый этап при пропусках новых групповых команд")
            (isolated "прекратил групповое задание, подтверждённые команды устарели, локальное управление сохранено")))
    , (26, FlightSpec NeighborMismatch NeighborMismatch Separation
        "продолжает согласованное полётное задание после восстановления подтверждённой топологии"
        (limited "перешёл на возврат с контролем дистанций по независимым измерениям")
        (Verified Separation
            (abort "приостановил групповое задание при недостоверной топологии, контролируемая дистанция сохранена")
            (flight uncertainControl Catastrophic "прервал групповой манёвр, измеренная дистанция до соседа вышла за критический допуск")))
    , (27, FlightSpec Load Delay CommandAge
        "продолжает задание после восстановления своевременной обработки команд на резерве"
        (isolated "завершил штатное задание и перешёл в режим посадки по автономному плану")
        (Verified CommandAge
            (locallyRunning "выполняет последний подтверждённый этап при задержках очереди команд")
            (isolated "прекратил групповое задание после устойчивого устаревания команд")))
    ]

monitorCaption :: Metric -> String
monitorCaption key =
    measure rule ++ ". " ++ direction ++ show (reference rule) ++ " "
        ++ unit rule ++ ", допуски " ++ show (tolerance rule)
        ++ "/" ++ show (criticalTolerance rule) ++ ", " ++ show (seconds rule) ++ " с"
  where
    rule = ruleFor key
    direction = case comparison rule of
        Above -> "Превышение от "
        Below -> "Снижение от "
        Absolute -> "Отклонение от "

flightCondition :: Unresolved -> String
flightCondition (Fixed _) = "Функциональный результат по журналу защитных средств"
flightCondition (Verified key _ _) = "Оценка по бортовому журналу. " ++ monitorCaption key
